//! Takes a new file off Box again that the user renamed or deleted here while it was being sent.

use super::cache::normalize_rel;
use super::{HydrationCacheManager, HydrationError};
use crate::box_api::{BoxApiError, BoxEntry};
use crate::reconciler::MAY_STILL_ARRIVE;
use chrono::Utc;
use std::collections::hash_map::Entry;
use std::collections::HashMap;

impl HydrationCacheManager {
    /// Finishes what an earlier run, or a failed request, has left. Returns how many files are to
    /// be looked for again later.
    pub async fn remove_withdrawn_uploads(
        &self,
        sync_root_id: i64,
    ) -> Result<usize, HydrationError> {
        let uploads = self
            .run_store(move |s| s.list_withdrawn_uploads(sync_root_id))
            .await?;
        let mut left = 0;
        let mut listed_folders: HashMap<String, Vec<BoxEntry>> = HashMap::new();
        for upload in uploads {
            let matched_entry = if upload.sha1s.is_empty() {
                None
            } else {
                let entries = match listed_folders.entry(upload.parent_box_id.clone()) {
                    Entry::Occupied(occ) => occ.into_mut(),
                    Entry::Vacant(vac) => {
                        let fetched = match self
                            .client
                            .list_all_folder_items(&upload.parent_box_id)
                            .await
                        {
                            Ok(entries) => entries,
                            Err(BoxApiError::NotFound(_)) => Vec::new(),
                            Err(err) => return Err(err.into()),
                        };
                        vac.insert(fetched)
                    }
                };
                entries
                    .iter()
                    .find(|entry| {
                        entry.item_type == "file"
                            && entry.name == upload.name
                            && entry.sha1.as_ref().is_some_and(|sha1| {
                                upload.sha1s.iter().any(|s| s.eq_ignore_ascii_case(sha1))
                            })
                    })
                    .cloned()
            };
            let is_settled = match matched_entry {
                Some(entry) => {
                    let removed = self
                        .take_off_box(sync_root_id, &upload.parent_box_id, &entry)
                        .await?;
                    if removed {
                        if let Some(entries) = listed_folders.get_mut(&upload.parent_box_id) {
                            entries.retain(|e| e.id != entry.id);
                        }
                    }
                    removed
                }
                None => {
                    !self.has_active_uploads()
                        && Utc::now() - upload.last_active_at > MAY_STILL_ARRIVE
                }
            };
            if is_settled {
                let parent_box_id = upload.parent_box_id;
                let name = upload.name;
                self.run_store(move |s| {
                    s.forget_withdrawn_upload(sync_root_id, &parent_box_id, &name)
                })
                .await?;
            } else {
                left += 1;
            }
        }
        Ok(left)
    }

    /// For an upload that has just finished and that no staged file belongs to any more. What
    /// fails here is repeated by [`Self::remove_withdrawn_uploads`].
    pub(super) async fn withdraw_finished_upload(
        &self,
        sync_root_id: i64,
        rel_path: &str,
        parent_box_id: &str,
        entry: &BoxEntry,
    ) {
        let rel_path = normalize_rel(rel_path);
        let name = rel_path.rsplit('/').next().unwrap_or(&rel_path).to_string();
        let taken_off = self.take_off_box(sync_root_id, parent_box_id, entry).await;
        let settled = match taken_off {
            Ok(true) => {
                let p_box = parent_box_id.to_string();
                self.run_store(move |s| s.forget_withdrawn_upload(sync_root_id, &p_box, &name))
                    .await
            }
            Ok(false) => Ok(()),
            Err(err) => Err(err),
        };
        if let Err(err) = settled {
            tracing::warn!(
                rel_path,
                error = %err,
                "could not take a file off Box that was renamed or deleted while it was being sent; will retry"
            );
        }
    }

    /// Returns `false` when someone here is using `entry` in the meantime.
    async fn take_off_box(
        &self,
        sync_root_id: i64,
        parent_box_id: &str,
        entry: &BoxEntry,
    ) -> Result<bool, HydrationError> {
        // Check before hiding so an already-recreated or edited live file is never stripped from
        // the mount metadata table or listings in flight.
        let edited = self
            .store
            .get_dirty_staging_by_box_id(sync_root_id, &entry.id)?;
        let is_withdrawn =
            self.store
                .is_withdrawn_upload(sync_root_id, parent_box_id, &entry.name)?;
        if edited.is_some() || !is_withdrawn {
            return Ok(false);
        }
        // Hidden next, so that nobody opens it now and saves into a file that is about to go.
        if let Some(observer) = self.upload_observer(sync_root_id) {
            if !observer.hide_withdrawn(entry).await {
                return Ok(false);
            }
        }
        let edited = self
            .store
            .get_dirty_staging_by_box_id(sync_root_id, &entry.id)?;
        // The user may have made the file once more since it was looked for on Box.
        let is_withdrawn =
            self.store
                .is_withdrawn_upload(sync_root_id, parent_box_id, &entry.name)?;
        if edited.is_some() || !is_withdrawn {
            return Ok(false);
        }
        match self
            .client
            .delete_file(&entry.id, entry.etag.as_deref())
            .await
        {
            Ok(()) => {
                tracing::info!(
                    box_id = %entry.id,
                    name = %entry.name,
                    "took a file off Box that was renamed or deleted while it was being sent"
                );
                Ok(true)
            }
            // Gone already, or changed by someone else and so not ours to remove.
            Err(BoxApiError::NotFound(_) | BoxApiError::PreconditionFailed { .. }) => Ok(true),
            Err(err) => Err(err.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthError, AuthProvider};
    use crate::box_api::{BoxApiClient, BoxApiConfig};
    use crate::db::{
        DirtyStagingState, NewDirtyStagingFile, NewSyncRoot, StateStore, SyncMode,
        TransferDirection, UnconfirmedTransfer,
    };
    use crate::hydration::HydrationConfig;
    use crate::paths::AppPaths;
    use async_trait::async_trait;
    use std::sync::Arc;
    use std::time::Duration as StdDuration;
    use tempfile::TempDir;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct TestAuth;

    #[async_trait]
    impl AuthProvider for TestAuth {
        fn provider_name(&self) -> &'static str {
            "test"
        }

        async fn access_token(&self) -> Result<String, AuthError> {
            Ok("test-token".to_string())
        }

        async fn force_refresh(&self) -> Result<String, AuthError> {
            Ok("test-token".to_string())
        }

        async fn is_authenticated(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn test_remove_withdrawn_uploads_deduplicates_folder_listing_and_skips_empty_sha1s() {
        let tmp = TempDir::new().unwrap();
        let app_paths = AppPaths::from_root(tmp.path().join("state"));
        app_paths.ensure_dirs().unwrap();
        let store = Arc::new(StateStore::open(&app_paths.db_path()).unwrap());
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Online".to_string(),
                sync_mode: SyncMode::OnlineOnly,
                local_path: tmp.path().join("Online").display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-withdrawn-dedup".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let server = MockServer::start().await;
        // Parent "p1" has two withdrawn uploads with sha1s -> must be listed EXACTLY ONCE.
        Mock::given(method("GET"))
            .and(path("/2.0/folders/p1/items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [
                    {
                        "type": "file",
                        "id": "f1",
                        "name": "a.txt",
                        "sha1": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "etag": "1"
                    },
                    {
                        "type": "file",
                        "id": "f2",
                        "name": "b.txt",
                        "sha1": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        "etag": "1"
                    }
                ],
                "total_count": 2,
                "offset": 0,
                "limit": 1000
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/2.0/files/f1"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/2.0/files/f2"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        // Parent "p_empty" has a withdrawn upload with empty sha1s -> must NEVER be listed!
        Mock::given(method("GET"))
            .and(path("/2.0/folders/p_empty/items"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let client = Arc::new(
            BoxApiClient::new(
                Arc::new(TestAuth),
                BoxApiConfig {
                    api_base_url: server.uri(),
                    upload_base_url: server.uri(),
                    max_retries: 0,
                    base_retry_delay: StdDuration::from_millis(1),
                    request_timeout: StdDuration::from_secs(5),
                },
            )
            .unwrap(),
        );
        let mgr = HydrationCacheManager::open(
            app_paths,
            Arc::clone(&store),
            client,
            HydrationConfig::default(),
        )
        .unwrap();

        // Create three Uploading dirty staging rows and discard them so `withdrawn_uploads` records
        // all three via the real production path.
        for (idx, (parent_box_id, rel_path, sha1_opt)) in [
            (
                "p1",
                "sub/a.txt",
                Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ),
            (
                "p1",
                "sub/b.txt",
                Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            ),
            ("p_empty", "ghost.txt", None),
        ]
        .into_iter()
        .enumerate()
        {
            if let Some(sha1) = sha1_opt {
                store
                    .note_unconfirmed_transfer(&UnconfirmedTransfer {
                        sync_root_id: root.id,
                        direction: TransferDirection::Upload,
                        rel_path: rel_path.to_string(),
                        parent_box_id: Some(parent_box_id.to_string()),
                        box_id: None,
                        sha1: sha1.to_string(),
                        etag: None,
                        remote_modified_at: None,
                        size: 5,
                        local_mtime_ns: None,
                        local_dev: None,
                        local_ino: None,
                        noted_at: Utc::now(),
                    })
                    .unwrap();
            }
            let row = store
                .upsert_dirty_staging_file(&NewDirtyStagingFile {
                    sync_root_id: root.id,
                    rel_path: rel_path.to_string(),
                    parent_box_id: parent_box_id.to_string(),
                    box_file_id: None,
                    base_etag: None,
                    base_sha1: None,
                    content_modified_at: None,
                    staging_path: tmp.path().join(format!("s{idx}.stg")).display().to_string(),
                    size: 5,
                    local_mtime_ns: 1,
                    dirty_state: DirtyStagingState::Uploading,
                    rejection_reason: None,
                    last_error: None,
                })
                .unwrap();
            store.discard_dirty_staging_file(row.id).unwrap();
        }

        // The two `p1` uploads are deleted via 1 single folder listing; `p_empty` makes 0 Box
        // requests and stays pending until `MAY_STILL_ARRIVE` expires.
        let remaining = mgr.remove_withdrawn_uploads(root.id).await.unwrap();
        assert_eq!(remaining, 1);
        let left = store.list_withdrawn_uploads(root.id).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].parent_box_id, "p_empty");
        assert!(left[0].sha1s.is_empty());
    }
}
