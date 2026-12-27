// SPDX-License-Identifier: AGPL-3.0-or-later
// OpenBoxSync KDE Plasma 6 Dolphin Overlay Badge Plugin (KOverlayIconPlugin)
// Unofficial — not affiliated with Box, Inc. Provided AS IS without warranty.

#ifndef OPENBOXSYNC_DOLPHIN_BADGES_H
#define OPENBOXSYNC_DOLPHIN_BADGES_H

#include <KOverlayIconPlugin>
#include <QFileSystemWatcher>
#include <QHash>
#include <QMutex>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QUrl>

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <vector>

class OpenBoxSyncOverlayPlugin final : public KOverlayIconPlugin
{
    Q_OBJECT
    Q_PLUGIN_METADATA(IID "org.kde.overlayicon.openboxsync" FILE "openboxsync_dolphin_badges.json")

public:
    explicit OpenBoxSyncOverlayPlugin(QObject *parent = nullptr);
    OpenBoxSyncOverlayPlugin(QObject *parent, const QString &realHomeOverride);
    ~OpenBoxSyncOverlayPlugin() override;

    QStringList getOverlays(const QUrl &item) override;

private:
    struct BatchItemResult {
        QString status;
        bool inSyncRoot = false;
    };

    struct CacheEntry {
        QStringList overlays;
        qint64 expiresAtMs = 0;
        quint64 lastAccessSeq = 0;
        bool inSyncRoot = false;
        bool isSyncing = false;
        QSet<QUrl> urls;
    };

    void ensureConfigWatchPaths();
    void onConfigWatcherSignal();
    void handleConfigWatchTriggered();
    void evictCacheEntriesLocked(qint64 nowMs, qsizetype incomingCount);
    void scheduleFlushOnUiThread();
    void enqueueBatchFlush();
    void enqueuePeriodicRefresh();
    void workerLoop();
    void applyBatchResultsOnUiThread(
        const QVector<QPair<QUrl, QStringList>> &updates,
        bool hasSyncRootEntries,
        int nextRefreshIntervalMs);
    QString resolveSocketPathAndEpochCached(qint64 nowMs, bool forceReload, bool *epochChanged);
    void refreshOverlayMapIfNeeded(qint64 nowMs);

    static QString resolveRealUserHome();
    static QString resolveSocketPathAndEpoch(const QString &realHome, quint64 *outEpoch);
    static QStringList statusToOverlays(const QString &status, const QString &realHome);
    static QHash<QString, BatchItemResult> querySocketBatch(
        const QString &socketPath,
        const QStringList &paths,
        int wakeFd,
        bool *ipcOk);
    static QHash<QString, BatchItemResult> querySocketSingleChunk(
        const QString &socketPath,
        const QStringList &paths,
        int wakeFd,
        bool *ipcOk);
    static QString readStatusXattrFallback(const QString &localPath);

    QString m_realHome;
    QString m_configParentDirPath;
    QString m_configDirPath;
    QString m_configFilePath;
    QString m_cachedSocketPath;
    qint64 m_socketConfigCheckedAtMs = 0;
    qint64 m_socketConfigMtimeMs = -2;
    quint64 m_lastBadgeEpoch = 0;
    bool m_badgeEpochInitialized = false;
    int m_consecutiveOfflineCount = 0;
    QHash<QString, QStringList> m_overlayMapByStatus;
    qint64 m_overlayMapRefreshedAtMs = 0;
    mutable QMutex m_cacheMutex;
    quint64 m_cacheAccessSeq = 0;
    QHash<QString, CacheEntry> m_cache;
    QHash<QString, QSet<QUrl>> m_pendingUrlsByPath;
    QFileSystemWatcher m_configWatcher;
    QTimer m_configDebounceTimer;
    QTimer m_coalesceTimer;
    QTimer m_refreshTimer;

    std::mutex m_workerMutex;
    std::condition_variable m_workerCv;
    std::vector<QPair<QString, QList<QUrl>>> m_workQueue;
    std::atomic<bool> m_configWatchPending{false};
    std::atomic<bool> m_shuttingDown{false};
    int m_wakePipe[2] = {-1, -1};
    std::thread m_workerThread;
};

#endif // OPENBOXSYNC_DOLPHIN_BADGES_H
