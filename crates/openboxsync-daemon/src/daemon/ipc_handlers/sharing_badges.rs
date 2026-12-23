use super::ipc_err;
use crate::daemon::*;
use openboxsync_core::sharing::SharedLinkAccess;

impl DaemonController {
    pub(super) async fn ipc_query_path_badges(&self, paths: &[String]) -> IpcResponse {
        match self.query_path_badges(paths).await {
            Ok(entries) => IpcResponse::Ok(IpcPayload::PathBadges(entries)),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_set_file_manager_badges(&self, enabled: bool) -> IpcResponse {
        match self.set_file_manager_badges(enabled).await {
            Ok(dto) => IpcResponse::Ok(IpcPayload::BadgesStatus(dto)),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_copy_box_links(
        &self,
        paths: &[String],
        access_override: Option<SharedLinkAccess>,
    ) -> IpcResponse {
        match self.copy_box_links(paths, access_override).await {
            Ok(result) => IpcResponse::Ok(IpcPayload::BoxLinksResolved(result)),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_copy_box_item_link(
        &self,
        box_item_id: &str,
        is_dir: bool,
        name: Option<&str>,
        parent_box_folder_id: Option<&str>,
        access_override: Option<SharedLinkAccess>,
    ) -> IpcResponse {
        match self
            .copy_box_item_link(
                box_item_id,
                is_dir,
                name,
                parent_box_folder_id,
                access_override,
            )
            .await
        {
            Ok(result) => IpcResponse::Ok(IpcPayload::BoxLinksResolved(result)),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_resolve_box_web_urls(&self, paths: &[String]) -> IpcResponse {
        match self.resolve_box_web_urls(paths).await {
            Ok(result) => IpcResponse::Ok(IpcPayload::BoxWebUrlsResolved(result)),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) fn ipc_get_share_settings(&self) -> IpcResponse {
        match self.get_share_settings() {
            Ok(dto) => IpcResponse::Ok(IpcPayload::ShareSettings(dto)),
            Err(err) => ipc_err(err),
        }
    }

    pub(super) async fn ipc_set_default_shared_link_access(
        &self,
        access: SharedLinkAccess,
    ) -> IpcResponse {
        match self.set_default_shared_link_access(access).await {
            Ok(dto) => IpcResponse::Ok(IpcPayload::ShareSettings(dto)),
            Err(err) => ipc_err(err),
        }
    }
}
