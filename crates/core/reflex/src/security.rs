//! Fixed per-route state. Only a local report can start a hold.
use blackwall_event::{ContractViolation, Finding, SecurityReport};
use serde::Serialize;

#[derive(Default, Clone, Copy, Serialize)]
pub struct RouteSecurity {
    pub report: Option<SecurityReport>,
    pub until_ms: u64,
    pub initial_rejected: u64,
    pub policy_rejected: u64,
    pub extensions: u64,
    pub request_violations: u64,
    pub response_violations: u64,
    pub blocked_requests: u64,
    pub blocked_responses: u64,
    #[serde(skip)]
    next_sample: [u64; 2],
}

impl RouteSecurity {
    // Retransmissions cannot prolong an incident. A different report supersedes it.
    pub fn update(
        &mut self,
        route: u8,
        finding: Finding,
        now: u64,
        duration: u64,
        enforce: bool,
    ) -> Option<SecurityReport> {
        if self
            .report
            .is_some_and(|old| old.finding == finding && now < old.expires_ms)
        {
            return None;
        }
        let clear = finding == Finding::Clear;
        self.until_ms = if enforce && !clear {
            now.saturating_add(5000)
        } else {
            0
        };
        let report = SecurityReport {
            route,
            finding,
            revision: self.report.map_or(1, |r| r.revision.saturating_add(1)),
            initial_until_ms: self.until_ms,
            expires_ms: if clear {
                now
            } else {
                now.saturating_add(duration)
            },
        };
        self.report = Some(report);
        Some(report)
    }

    pub fn current(&self, report: SecurityReport, now: u64) -> bool {
        report.finding != Finding::Clear && self.report == Some(report) && now < report.expires_ms
    }

    pub fn extend(&mut self, report: SecurityReport, now: u64) -> bool {
        if !self.current(report, now)
            || report.initial_until_ms == 0
            || self.until_ms >= report.expires_ms
        {
            return false;
        }
        self.until_ms = report.expires_ms;
        self.extensions += 1;
        true
    }

    pub fn revoke_extension(&mut self) {
        if let Some(report) = self.report {
            self.until_ms = report.initial_until_ms;
        }
    }

    pub fn reject(&mut self, now: u64) -> bool {
        if now >= self.until_ms {
            return false;
        }
        if self.report.is_some_and(|r| now < r.initial_until_ms) {
            self.initial_rejected += 1;
        } else {
            self.policy_rejected += 1;
        }
        true
    }

    pub fn sample(&mut self, event: ContractViolation, now: u64) -> bool {
        if event.response {
            self.response_violations += 1;
            self.blocked_responses += u64::from(event.blocked);
        } else {
            self.request_violations += 1;
            self.blocked_requests += u64::from(event.blocked);
        }
        let next = &mut self.next_sample[usize::from(event.response)];
        if now < *next {
            return false;
        }
        *next = now.saturating_add(1000);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_is_bound_to_report_and_clear_invalidates_inflight_reviews() {
        let mut guard = RouteSecurity::default();
        let first = guard
            .update(0, Finding::DataExposure, 100, 8000, true)
            .unwrap();
        assert!(guard.reject(5099));
        assert!(!guard.reject(5100));
        assert!(
            guard
                .update(0, Finding::DataExposure, 5500, 8000, true)
                .is_none()
        );
        assert!(guard.extend(first, 6000));
        assert!(guard.reject(8099));
        assert!(!guard.reject(8100));
        assert!(!guard.extend(first, 8100));
        let second = guard
            .update(0, Finding::DataExposure, 8100, 8000, true)
            .unwrap();
        guard.update(0, Finding::Clear, 8100, 8000, true);
        assert!(!guard.extend(second, 8100));
        assert!(!guard.reject(8100));
        let last = guard
            .update(0, Finding::IntegrityViolation, 8101, 8000, false)
            .unwrap();
        assert!(!guard.extend(last, 8102));
        assert!(!guard.reject(8102));
    }
}
