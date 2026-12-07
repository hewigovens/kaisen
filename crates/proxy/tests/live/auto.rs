use crate::config::{auto, DIAL_TIMEOUT};
use crate::http::{assert_bulk_download, assert_get};

#[tokio::test]
#[ignore = "live: needs a real proxy, run with --ignored"]
async fn prewarms_and_dials() {
    let outbound = auto();
    tokio::time::timeout(DIAL_TIMEOUT, outbound.prewarm())
        .await
        .expect("prewarm timed out");
    assert_get(outbound.as_ref()).await;
    assert_bulk_download(outbound.as_ref()).await;
    outbound.on_network_changed();
    assert_get(outbound.as_ref()).await;
}
