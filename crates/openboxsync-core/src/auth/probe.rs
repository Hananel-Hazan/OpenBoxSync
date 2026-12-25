use crate::auth::AuthError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct BoxEnterpriseSummary {
    pub id: Option<String>,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct BoxUserSummary {
    pub id: String,
    pub name: String,
    pub login: String,
    pub enterprise: Option<BoxEnterpriseSummary>,
    #[serde(
        default,
        deserialize_with = "crate::box_api::deserialize_opt_nonneg_u64"
    )]
    pub max_upload_size: Option<u64>,
    #[serde(
        default,
        deserialize_with = "crate::box_api::deserialize_opt_nonneg_u64"
    )]
    pub space_amount: Option<u64>,
    #[serde(
        default,
        deserialize_with = "crate::box_api::deserialize_opt_nonneg_u64"
    )]
    pub space_used: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct BoxItemSummary {
    pub id: String,
    #[serde(rename = "type")]
    pub item_type: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct BoxFolderSummary {
    pub id: String,
    pub name: String,
    pub total_count: u64,
    pub entries: Vec<BoxItemSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    pub user: BoxUserSummary,
    pub root_folder: BoxFolderSummary,
}

#[derive(Deserialize)]
struct RawFolderResponse {
    id: String,
    name: String,
    item_collection: RawItemCollection,
}

#[derive(Deserialize)]
struct RawItemCollection {
    total_count: u64,
    entries: Vec<BoxItemSummary>,
}

/// Calls `GET /2.0/users/me` and `GET /2.0/folders/0` over HTTP/2 + `rustls` to verify connectivity.
pub async fn probe_box_api(
    api_base_url: &str,
    access_token: &str,
) -> Result<ProbeReport, AuthError> {
    probe_box_api_with_as_user(api_base_url, access_token, None).await
}

/// Calls `GET /2.0/users/me` with an optional enterprise `As-User` header to verify that a token
/// is live and accepted by Box (1 lightweight round-trip, no folder `"0"` dependency).
pub async fn probe_box_user_with_as_user(
    api_base_url: &str,
    access_token: &str,
    as_user_id: Option<&str>,
) -> Result<BoxUserSummary, AuthError> {
    let base = api_base_url.trim_end_matches('/');
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| AuthError::Http(e.to_string()))?;

    get_json(
        &client,
        &format!(
            "{base}/2.0/users/me?fields=id,name,login,enterprise,max_upload_size,space_amount,space_used"
        ),
        access_token,
        as_user_id,
    )
    .await
}

/// Calls `GET /2.0/users/me` and `GET /2.0/folders/0` with an optional enterprise `As-User` header.
pub async fn probe_box_api_with_as_user(
    api_base_url: &str,
    access_token: &str,
    as_user_id: Option<&str>,
) -> Result<ProbeReport, AuthError> {
    let base = api_base_url.trim_end_matches('/');
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| AuthError::Http(e.to_string()))?;

    let user: BoxUserSummary = get_json(
        &client,
        &format!(
            "{base}/2.0/users/me?fields=id,name,login,enterprise,max_upload_size,space_amount,space_used"
        ),
        access_token,
        as_user_id,
    )
    .await?;

    let raw_root: RawFolderResponse = get_json(
        &client,
        &format!("{base}/2.0/folders/0?limit=10&fields=id,name,item_collection"),
        access_token,
        as_user_id,
    )
    .await?;

    Ok(ProbeReport {
        user,
        root_folder: BoxFolderSummary {
            id: raw_root.id,
            name: raw_root.name,
            total_count: raw_root.item_collection.total_count,
            entries: raw_root.item_collection.entries,
        },
    })
}

async fn get_json<T: DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
    access_token: &str,
    as_user_id: Option<&str>,
) -> Result<T, AuthError> {
    let mut req = client.get(url).bearer_auth(access_token);
    if let Some(uid) = as_user_id.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header("As-User", uid);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| AuthError::Http(crate::box_api::sanitize_reqwest_error(&e, access_token)))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| AuthError::Http(crate::box_api::sanitize_reqwest_error(&e, access_token)))?;

    if !status.is_success() {
        let clean_body = crate::box_api::redact_urls_and_tokens(&body, access_token);
        let snippet = crate::truncate_utf8(&clean_body, 240);
        let safe_url = crate::box_api::redact_urls_and_tokens(url, access_token);
        let message = format!(
            "Box API returned HTTP {} for {}: {}",
            status.as_u16(),
            safe_url,
            snippet
        );
        // The page of a hotel network can say 403 as well; Box says it with an error object.
        let is_box_error = || {
            let answer = serde_json::from_str::<serde_json::Value>(&body).ok();
            answer.is_some_and(|answer| answer["type"] == "error")
        };
        return Err(match status.as_u16() {
            401 => AuthError::NotAuthenticated(message),
            403 if is_box_error() => AuthError::NotAuthenticated(message),
            _ => AuthError::Http(message),
        });
    }

    crate::auth::parse_token_answer(&body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_probe_box_api_success() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/2.0/users/me"))
            .and(header("authorization", "Bearer live-tok-123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "8947519464",
                "name": "Alex Researcher",
                "login": "alex.researcher@example.edu",
                "enterprise": { "id": "123", "name": "Example University" }
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/0"))
            .and(header("authorization", "Bearer live-tok-123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "0",
                "name": "All Files",
                "item_collection": {
                    "total_count": 2,
                    "entries": [
                        { "id": "10", "type": "folder", "name": "Research" },
                        { "id": "11", "type": "file", "name": "notes.txt" }
                    ]
                }
            })))
            .mount(&server)
            .await;

        let report = probe_box_api(&server.uri(), "live-tok-123").await.unwrap();
        assert_eq!(report.user.login, "alex.researcher@example.edu");
        assert_eq!(
            report.user.enterprise.as_ref().map(|e| e.name.as_str()),
            Some("Example University")
        );
        assert_eq!(report.user.max_upload_size, None);
        assert_eq!(report.user.space_amount, None);
        assert_eq!(report.user.space_used, None);
        assert_eq!(report.root_folder.total_count, 2);
        assert_eq!(report.root_folder.entries.len(), 2);
    }

    #[tokio::test]
    async fn test_probe_box_api_parses_user_limits_and_unlimited_negative_space() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/2.0/users/me"))
            .and(wiremock::matchers::query_param(
                "fields",
                "id,name,login,enterprise,max_upload_size,space_amount,space_used",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "42",
                "name": "Lab User",
                "login": "lab@example.edu",
                "enterprise": null,
                "max_upload_size": 16_106_127_360_u64,
                "space_amount": -1_i64,
                "space_used": 1_048_576_u64
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/2.0/folders/0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "0",
                "name": "All Files",
                "item_collection": { "total_count": 0, "entries": [] }
            })))
            .mount(&server)
            .await;

        let report = probe_box_api(&server.uri(), "tok").await.unwrap();
        assert_eq!(report.user.max_upload_size, Some(16_106_127_360));
        assert_eq!(report.user.space_amount, None);
        assert_eq!(report.user.space_used, Some(1_048_576));
    }

    #[tokio::test]
    async fn test_probe_box_api_unauthorized_redacts_token() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/2.0/users/me"))
            .respond_with(ResponseTemplate::new(401).set_body_string("unauthorized"))
            .mount(&server)
            .await;

        let secret = "top-secret-bearer-token-xyz";
        let err = probe_box_api(&server.uri(), secret).await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("401"));
        assert!(!msg.contains(secret));
    }
}
