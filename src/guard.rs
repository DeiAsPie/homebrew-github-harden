use crate::plan_store::{send_guard_legacy, ApplyReport, PlanRecord};
use crate::transport::{Transport, TransportError};

/// Create `.github/workflows/privacy-guard.yml` via a pull request and record its undo command.
pub async fn send_guard(
    transport: &dyn Transport,
    rec: &PlanRecord,
    report: &mut ApplyReport,
) -> Result<bool, TransportError> {
    send_guard_legacy(transport, rec, report).await
}
