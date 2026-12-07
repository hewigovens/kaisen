use crate::config::h3;
use crate::http::{assert_bulk_download, assert_bulk_upload, assert_concurrent_gets, assert_get};

#[tokio::test]
#[ignore = "live: needs a real proxy, run with --ignored"]
async fn get() {
    assert_get(h3().as_ref()).await;
}

#[tokio::test]
#[ignore = "live: needs a real proxy, run with --ignored"]
async fn concurrent_streams_share_one_session() {
    assert_concurrent_gets(h3()).await;
}

#[tokio::test]
#[ignore = "live: needs a real proxy, run with --ignored"]
async fn bulk_download() {
    assert_bulk_download(h3().as_ref()).await;
}

#[tokio::test]
#[ignore = "live: needs a real proxy, run with --ignored"]
async fn bulk_upload() {
    assert_bulk_upload(h3().as_ref()).await;
}
