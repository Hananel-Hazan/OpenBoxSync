// SPDX-License-Identifier: AGPL-3.0-or-later
// OpenBoxSync KDE Plasma 6 Dolphin Overlay Badge Plugin (KOverlayIconPlugin)
// Unofficial — not affiliated with Box, Inc. Provided AS IS without warranty.

#include "openboxsync_dolphin_badges.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMetaObject>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace {
constexpr int kMaxCacheEntries = 8192;
constexpr int kMaxBatchPaths = 512;
constexpr int kMaxLiveWatchPaths = 512;
constexpr qint64 kSteadyCacheTtlMs = 15000;
constexpr qint64 kSyncingCacheTtlMs = 2000;
constexpr qint64 kConfigRecheckIntervalMs = 5000;
constexpr qint64 kIconRecheckIntervalMs = 30000;
constexpr int kCoalesceDelayMs = 30;
constexpr int kLiveRefreshIntervalMs = 2000;
constexpr int kSocketTimeoutMs = 1500;
constexpr size_t kMaxIpcReplyBytes = 1024 * 1024;
constexpr const char *kStatusXattr = "user.openboxsync.status";
} // namespace

OpenBoxSyncOverlayPlugin::OpenBoxSyncOverlayPlugin(QObject *parent)
    : KOverlayIconPlugin(parent)
    , m_realHome(resolveRealUserHome())
{
    if (::pipe2(m_wakePipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        m_wakePipe[0] = -1;
        m_wakePipe[1] = -1;
    }

    m_coalesceTimer.setSingleShot(true);
    m_coalesceTimer.setInterval(kCoalesceDelayMs);
    connect(&m_coalesceTimer, &QTimer::timeout, this, &OpenBoxSyncOverlayPlugin::enqueueBatchFlush);

    m_refreshTimer.setSingleShot(false);
    m_refreshTimer.setInterval(kLiveRefreshIntervalMs);
    connect(&m_refreshTimer, &QTimer::timeout, this, &OpenBoxSyncOverlayPlugin::enqueuePeriodicRefresh);

    m_workerThread = std::thread(&OpenBoxSyncOverlayPlugin::workerLoop, this);
}

OpenBoxSyncOverlayPlugin::~OpenBoxSyncOverlayPlugin()
{
    m_coalesceTimer.stop();
    m_refreshTimer.stop();
    m_shuttingDown.store(true);
    if (m_wakePipe[1] >= 0) {
        const char wakeByte = 1;
        const ssize_t wrote = ::write(m_wakePipe[1], &wakeByte, 1);
        (void)wrote;
    }
    m_workerCv.notify_all();
    if (m_workerThread.joinable()) {
        m_workerThread.join();
    }
    if (m_wakePipe[0] >= 0) {
        ::close(m_wakePipe[0]);
    }
    if (m_wakePipe[1] >= 0) {
        ::close(m_wakePipe[1]);
    }
}

QStringList OpenBoxSyncOverlayPlugin::getOverlays(const QUrl &item)
{
    if (!item.isLocalFile()) {
        return {};
    }
    const QString localPath = QDir::cleanPath(item.toLocalFile());
    if (localPath.isEmpty()) {
        return {};
    }

    const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
    QStringList cachedOverlays;
    bool needRefresh = true;

    {
        QMutexLocker locker(&m_cacheMutex);
        auto it = m_cache.find(localPath);
        if (it != m_cache.end()) {
            it->urls.insert(item);
            cachedOverlays = it->overlays;
            needRefresh = (nowMs >= it->expiresAtMs);
        }
        if (needRefresh) {
            m_pendingUrlsByPath[localPath].insert(item);
        }
    }

    if (needRefresh) {
        scheduleFlushOnUiThread();
    }
    return cachedOverlays;
}

void OpenBoxSyncOverlayPlugin::scheduleFlushOnUiThread()
{
    if (!m_coalesceTimer.isActive()) {
        m_coalesceTimer.start();
    }
}

void OpenBoxSyncOverlayPlugin::enqueueBatchFlush()
{
    std::vector<QPair<QString, QList<QUrl>>> batch;
    {
        QMutexLocker locker(&m_cacheMutex);
        if (m_pendingUrlsByPath.isEmpty()) {
            return;
        }
        batch.reserve(static_cast<size_t>(m_pendingUrlsByPath.size()));
        for (auto it = m_pendingUrlsByPath.cbegin(); it != m_pendingUrlsByPath.cend(); ++it) {
            batch.emplace_back(it.key(), it.value().values());
        }
        m_pendingUrlsByPath.clear();
    }

    {
        std::lock_guard<std::mutex> lk(m_workerMutex);
        for (auto &entry : batch) {
            m_workQueue.push_back(std::move(entry));
        }
    }
    m_workerCv.notify_one();
}

void OpenBoxSyncOverlayPlugin::enqueuePeriodicRefresh()
{
    std::vector<QPair<QString, QList<QUrl>>> batch;
    {
        QMutexLocker locker(&m_cacheMutex);
        for (auto it = m_cache.cbegin(); it != m_cache.cend(); ++it) {
            // Only re-poll items that are actively syncing so an idle Dolphin window consumes 0% CPU.
            if (it->inSyncRoot && it->isSyncing && !it->urls.isEmpty()) {
                batch.emplace_back(it.key(), it->urls.values());
                if (static_cast<int>(batch.size()) >= kMaxLiveWatchPaths) {
                    break;
                }
            }
        }
    }

    if (batch.empty()) {
        m_refreshTimer.stop();
        return;
    }

    {
        std::lock_guard<std::mutex> lk(m_workerMutex);
        if (!m_workQueue.empty()) {
            return;
        }
        for (auto &entry : batch) {
            m_workQueue.push_back(std::move(entry));
        }
    }
    m_workerCv.notify_one();
}

void OpenBoxSyncOverlayPlugin::workerLoop()
{
    while (!m_shuttingDown.load()) {
        std::vector<QPair<QString, QList<QUrl>>> pending;
        {
            std::unique_lock<std::mutex> lk(m_workerMutex);
            m_workerCv.wait(lk, [this] {
                return m_shuttingDown.load() || !m_workQueue.empty();
            });
            if (m_shuttingDown.load()) {
                return;
            }
            pending.swap(m_workQueue);
        }

        QStringList uniquePaths;
        QHash<QString, QSet<QUrl>> urlsByPath;
        for (const auto &pair : pending) {
            if (!urlsByPath.contains(pair.first)) {
                uniquePaths.append(pair.first);
            }
            auto &urlSet = urlsByPath[pair.first];
            for (const QUrl &u : pair.second) {
                urlSet.insert(u);
            }
        }
        if (uniquePaths.isEmpty()) {
            continue;
        }

        const qint64 preBatchMs = QDateTime::currentMSecsSinceEpoch();
        const QString socketPath = resolveSocketPathCached(preBatchMs);
        refreshOverlayMapIfNeeded(preBatchMs);
        bool ipcOk = false;
        QHash<QString, BatchItemResult> statuses =
            querySocketBatch(socketPath, uniquePaths, m_wakePipe[0], &ipcOk);
        if (m_shuttingDown.load()) {
            return;
        }

        if (!ipcOk) {
            for (const QString &p : uniquePaths) {
                if (statuses.contains(p)) {
                    continue;
                }
                const QString xattrSt = readStatusXattrFallback(p);
                if (!xattrSt.isEmpty()) {
                    statuses.insert(p, BatchItemResult{xattrSt, true});
                }
            }
        }

        const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
        QVector<QPair<QUrl, QStringList>> changedSignals;
        bool hasActiveSyncingEntries = false;

        {
            QMutexLocker locker(&m_cacheMutex);
            if (m_cache.size() + uniquePaths.size() > kMaxCacheEntries) {
                QHash<QString, CacheEntry> preserved;
                for (auto it = m_cache.cbegin(); it != m_cache.cend(); ++it) {
                    if (it->inSyncRoot && it->isSyncing && !it->urls.isEmpty()
                        && preserved.size() < kMaxLiveWatchPaths) {
                        preserved.insert(it.key(), it.value());
                    }
                }
                m_cache.swap(preserved);
            }
            for (const QString &p : uniquePaths) {
                if (!ipcOk && !statuses.contains(p)) {
                    // Transient daemon restart / socket timeout / `daemon_busy`: do NOT poison
                    // `m_cache` with a 15s `"untracked"` negative cache entry.
                    continue;
                }
                const BatchItemResult itemRes = statuses.value(p);
                const bool itemSyncing = (itemRes.status == QLatin1String("syncing"));
                const qint64 expiresAt =
                    nowMs + (itemSyncing ? kSyncingCacheTtlMs : kSteadyCacheTtlMs);
                const QStringList nextOverlays = m_overlayMapByStatus.value(itemRes.status);
                const CacheEntry prevEntry = m_cache.value(p);
                QSet<QUrl> mergedUrls = prevEntry.urls;
                const auto reqUrls = urlsByPath.value(p);
                for (const QUrl &u : reqUrls) {
                    mergedUrls.insert(u);
                }

                m_cache.insert(
                    p,
                    CacheEntry{
                        nextOverlays,
                        expiresAt,
                        itemRes.inSyncRoot,
                        itemSyncing,
                        itemRes.inSyncRoot ? mergedUrls : QSet<QUrl>{},
                    });

                if (nextOverlays != prevEntry.overlays) {
                    for (const QUrl &u : mergedUrls) {
                        changedSignals.append(qMakePair(u, nextOverlays));
                    }
                }
            }

            for (auto it = m_cache.cbegin(); it != m_cache.cend(); ++it) {
                if (it->inSyncRoot && it->isSyncing && !it->urls.isEmpty()) {
                    hasActiveSyncingEntries = true;
                    break;
                }
            }
        }

        if (!m_shuttingDown.load()) {
            QMetaObject::invokeMethod(
                this,
                [this, changedSignals, hasActiveSyncingEntries]() {
                    applyBatchResultsOnUiThread(changedSignals, hasActiveSyncingEntries);
                },
                Qt::QueuedConnection);
        }
    }
}

void OpenBoxSyncOverlayPlugin::applyBatchResultsOnUiThread(
    const QVector<QPair<QUrl, QStringList>> &updates,
    bool hasSyncRootEntries)
{
    for (const auto &pair : updates) {
        Q_EMIT overlaysChanged(pair.first, pair.second);
    }
    if (hasSyncRootEntries) {
        if (!m_refreshTimer.isActive()) {
            m_refreshTimer.start();
        }
    } else if (m_refreshTimer.isActive()) {
        m_refreshTimer.stop();
    }
}

QString OpenBoxSyncOverlayPlugin::resolveRealUserHome()
{
    struct passwd pwd {};
    struct passwd *result = nullptr;
    char buf[4096];
    if (getpwuid_r(getuid(), &pwd, buf, sizeof(buf), &result) == 0 && result != nullptr
        && result->pw_dir != nullptr && result->pw_dir[0] != '\0') {
        return QString::fromLocal8Bit(result->pw_dir);
    }
    return QDir::homePath();
}

QString OpenBoxSyncOverlayPlugin::resolveSocketPathCached(qint64 nowMs)
{
    if (!m_cachedSocketPath.isEmpty()
        && (nowMs - m_socketConfigCheckedAtMs) < kConfigRecheckIntervalMs) {
        return m_cachedSocketPath;
    }
    m_socketConfigCheckedAtMs = nowMs;

    const QString cfgPath = m_realHome + QStringLiteral("/.config/openboxsync/badges.json");
    const QFileInfo cfgInfo(cfgPath);
    const qint64 curMtimeMs = cfgInfo.exists() ? cfgInfo.lastModified().toMSecsSinceEpoch() : -1;
    if (!m_cachedSocketPath.isEmpty() && curMtimeMs == m_socketConfigMtimeMs) {
        return m_cachedSocketPath;
    }

    m_socketConfigMtimeMs = curMtimeMs;
    m_cachedSocketPath = resolveSocketPath(m_realHome);
    return m_cachedSocketPath;
}

void OpenBoxSyncOverlayPlugin::refreshOverlayMapIfNeeded(qint64 nowMs)
{
    if (!m_overlayMapByStatus.isEmpty()
        && (nowMs - m_overlayMapRefreshedAtMs) < kIconRecheckIntervalMs) {
        return;
    }
    m_overlayMapRefreshedAtMs = nowMs;
    const QString statuses[] = {
        QStringLiteral("online_only"),
        QStringLiteral("offline"),
        QStringLiteral("partial_offline"),
        QStringLiteral("syncing"),
        QStringLiteral("error"),
    };
    for (const QString &st : statuses) {
        m_overlayMapByStatus.insert(st, statusToOverlays(st, m_realHome));
    }
}

QString OpenBoxSyncOverlayPlugin::resolveSocketPath(const QString &realHome)
{
    const QByteArray envSock = qgetenv("OPENBOXSYNC_SOCKET").trimmed();
    if (!envSock.isEmpty()) {
        return QString::fromLocal8Bit(envSock);
    }

    const QString cfgPath = realHome + QStringLiteral("/.config/openboxsync/badges.json");
    QFile cfgFile(cfgPath);
    if (cfgFile.open(QIODevice::ReadOnly)) {
        const QJsonDocument doc = QJsonDocument::fromJson(cfgFile.readAll());
        if (doc.isObject()) {
            const QString sock = doc.object().value(QStringLiteral("socket_path")).toString().trimmed();
            if (!sock.isEmpty()) {
                return sock;
            }
            const QString sr = doc.object().value(QStringLiteral("state_root")).toString().trimmed();
            if (!sr.isEmpty()) {
                return sr + QStringLiteral("/run.sock");
            }
        }
    }

    const QByteArray envHome = qgetenv("OPENBOXSYNC_HOME").trimmed();
    if (!envHome.isEmpty()) {
        return QString::fromLocal8Bit(envHome) + QStringLiteral("/run.sock");
    }

    return realHome + QStringLiteral("/.local/share/openboxsync/run.sock");
}

QStringList OpenBoxSyncOverlayPlugin::statusToOverlays(
    const QString &status,
    const QString &realHome)
{
    QString customSvgName;
    QString fallbackIcon;

    if (status == QLatin1String("online_only")) {
        customSvgName = QStringLiteral("emblem-openboxsync-online-only.svg");
        fallbackIcon = QStringLiteral("cloud-download");
    } else if (status == QLatin1String("offline")) {
        customSvgName = QStringLiteral("emblem-openboxsync-offline.svg");
        fallbackIcon = QStringLiteral("emblem-checked");
    } else if (status == QLatin1String("partial_offline")) {
        customSvgName = QStringLiteral("emblem-openboxsync-partial-offline.svg");
        fallbackIcon = QStringLiteral("emblem-mounted");
    } else if (status == QLatin1String("syncing")) {
        customSvgName = QStringLiteral("emblem-openboxsync-syncing.svg");
        fallbackIcon = QStringLiteral("emblem-synchronizing-symbolic");
    } else if (status == QLatin1String("error")) {
        customSvgName = QStringLiteral("emblem-openboxsync-error.svg");
        fallbackIcon = QStringLiteral("emblem-error");
    } else {
        return {};
    }

    const QString customPath = realHome
        + QStringLiteral("/.local/share/icons/hicolor/scalable/emblems/") + customSvgName;
    if (QFileInfo::exists(customPath)) {
        return {customPath};
    }
    return {fallbackIcon};
}

QHash<QString, OpenBoxSyncOverlayPlugin::BatchItemResult>
OpenBoxSyncOverlayPlugin::querySocketBatch(
    const QString &socketPath,
    const QStringList &paths,
    int wakeFd,
    bool *ipcOk)
{
    if (ipcOk != nullptr) {
        *ipcOk = false;
    }
    QHash<QString, BatchItemResult> out;
    if (socketPath.isEmpty() || paths.isEmpty()) {
        return out;
    }

    for (qsizetype start = 0; start < paths.size(); start += kMaxBatchPaths) {
        const QStringList slice = paths.mid(start, kMaxBatchPaths);
        bool chunkOk = false;
        const auto partial = querySocketSingleChunk(socketPath, slice, wakeFd, &chunkOk);
        if (!chunkOk) {
            return out;
        }
        for (auto it = partial.cbegin(); it != partial.cend(); ++it) {
            out.insert(it.key(), it.value());
        }
    }
    if (ipcOk != nullptr) {
        *ipcOk = true;
    }
    return out;
}

namespace {
int pollSocketOrWake(int sockFd, short events, int wakeFd, int timeoutMs)
{
    if (wakeFd >= 0) {
        struct pollfd pfds[2] = {
            {sockFd, events, 0},
            {wakeFd, POLLIN, 0},
        };
        const int rc = ::poll(pfds, 2, timeoutMs);
        if (rc <= 0) {
            return rc;
        }
        if ((pfds[1].revents & POLLIN) != 0) {
            return -2;
        }
        return (pfds[0].revents & (events | POLLERR | POLLHUP)) != 0 ? 1 : 0;
    }
    struct pollfd pfd {
        sockFd, events, 0
    };
    return ::poll(&pfd, 1, timeoutMs);
}
} // namespace

QHash<QString, OpenBoxSyncOverlayPlugin::BatchItemResult>
OpenBoxSyncOverlayPlugin::querySocketSingleChunk(
    const QString &socketPath,
    const QStringList &paths,
    int wakeFd,
    bool *ipcOk)
{
    if (ipcOk != nullptr) {
        *ipcOk = false;
    }
    QHash<QString, BatchItemResult> out;
    if (socketPath.isEmpty() || paths.isEmpty()) {
        return out;
    }

    const QByteArray sockBytes = QFile::encodeName(socketPath);
    if (sockBytes.isEmpty() || static_cast<size_t>(sockBytes.size()) >= sizeof(sockaddr_un::sun_path)) {
        return out;
    }

    int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return out;
    }

    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sockBytes.constData(), static_cast<size_t>(sockBytes.size()));

    if (::connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0) {
        if (errno != EINPROGRESS) {
            ::close(fd);
            return out;
        }
        if (pollSocketOrWake(fd, POLLOUT, wakeFd, kSocketTimeoutMs) <= 0) {
            ::close(fd);
            return out;
        }
    }

    QJsonArray pathArr;
    for (const QString &p : paths) {
        pathArr.append(p);
    }
    QJsonObject reqObj;
    reqObj.insert(QStringLiteral("op"), QStringLiteral("query_path_badges"));
    reqObj.insert(QStringLiteral("paths"), pathArr);
    QByteArray payload = QJsonDocument(reqObj).toJson(QJsonDocument::Compact);
    payload.append('\n');

    ssize_t written = 0;
    while (written < payload.size()) {
        if (pollSocketOrWake(fd, POLLOUT, wakeFd, kSocketTimeoutMs) <= 0) {
            ::close(fd);
            return out;
        }
        const ssize_t n = ::send(fd, payload.constData() + written,
                                 static_cast<size_t>(payload.size() - written), MSG_NOSIGNAL);
        if (n <= 0) {
            if (errno == EINTR) {
                continue;
            }
            ::close(fd);
            return out;
        }
        written += n;
    }

    QByteArray replyBuf;
    char chunk[8192];
    bool sawNewline = false;
    while (static_cast<size_t>(replyBuf.size()) < kMaxIpcReplyBytes) {
        if (pollSocketOrWake(fd, POLLIN, wakeFd, kSocketTimeoutMs) <= 0) {
            break;
        }
        const ssize_t n = ::recv(fd, chunk, sizeof(chunk), 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        const char *nl = static_cast<const char *>(std::memchr(chunk, '\n', static_cast<size_t>(n)));
        if (nl != nullptr) {
            replyBuf.append(chunk, static_cast<qsizetype>(nl - chunk));
            sawNewline = true;
            break;
        }
        replyBuf.append(chunk, static_cast<qsizetype>(n));
    }
    ::close(fd);

    if (replyBuf.isEmpty() || !sawNewline) {
        return out;
    }

    const QJsonDocument respDoc = QJsonDocument::fromJson(replyBuf);
    if (!respDoc.isObject()) {
        return out;
    }
    const QJsonObject respObj = respDoc.object();
    if (respObj.value(QStringLiteral("status")).toString() != QLatin1String("ok")
        || respObj.value(QStringLiteral("kind")).toString() != QLatin1String("path_badges")) {
        return out;
    }

    if (ipcOk != nullptr) {
        *ipcOk = true;
    }
    const QJsonArray entries = respObj.value(QStringLiteral("data")).toArray();
    for (const QJsonValue &val : entries) {
        if (!val.isObject()) {
            continue;
        }
        const QJsonObject item = val.toObject();
        const QString itemPath = QDir::cleanPath(item.value(QStringLiteral("path")).toString());
        const QString st = item.value(QStringLiteral("status")).toString();
        const QJsonValue rootVal = item.value(QStringLiteral("sync_root_id"));
        const bool inSyncRoot = !rootVal.isNull() && !rootVal.isUndefined();
        if (!itemPath.isEmpty() && !st.isEmpty()) {
            out.insert(itemPath, BatchItemResult{st, inSyncRoot});
        }
    }
    return out;
}

QString OpenBoxSyncOverlayPlugin::readStatusXattrFallback(const QString &localPath)
{
    const QByteArray encoded = QFile::encodeName(localPath);
    if (encoded.isEmpty()) {
        return {};
    }
    char buf[64] = {0};
    const ssize_t len = ::lgetxattr(encoded.constData(), kStatusXattr, buf, sizeof(buf) - 1);
    if (len <= 0) {
        return {};
    }
    return QString::fromUtf8(buf, static_cast<qsizetype>(len)).trimmed();
}
