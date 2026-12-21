// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 assembler-0

/// What `budget_info` reports about a Budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BudgetInfo {
    /// How many times a Thread on this Budget was deferred because the
    /// Budget was exhausted (BUD-3). It never decreases (BUD-11).
    pub deferrals: u64,
    /// The highest priority a Thread on this Budget can have (BUD-1).
    pub ceiling: u8,
}

impl BudgetInfo {
    pub const fn from_words(words: [u64; 3]) -> Option<Self> {
        let [deferrals, ceiling, 0] = words else {
            return None;
        };
        if ceiling > u8::MAX as u64 {
            return None;
        }
        Some(Self {
            deferrals,
            ceiling: ceiling as u8,
        })
    }

    pub const fn words(self) -> [u64; 3] {
        [self.deferrals, self.ceiling as u64, 0]
    }
}

#[cfg(feature = "userspace")]
use crate::{
    object::Handle,
    status::StatusCode,
    syscall::{BUDGET_INFO, call},
};

/// Read the accounting of a Budget with QUERY, or of the Budget the caller
/// is charged to when `budget` is [`crate::syscall::ACTIVE_BUDGET`].
#[cfg(feature = "userspace")]
pub fn info(budget: Handle) -> Result<BudgetInfo, StatusCode> {
    BudgetInfo::from_words(call(BUDGET_INFO, budget, [0; 4])?).ok_or(StatusCode::INTERNAL_FAILURE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_info_words_round_trip_and_reject_reserved_bits() {
        let info = BudgetInfo { deferrals: 7, ceiling: 200 };
        assert_eq!(BudgetInfo::from_words(info.words()), Some(info));
        assert_eq!(BudgetInfo::from_words([0, 256, 0]), None);
        assert_eq!(BudgetInfo::from_words([0, 0, 1]), None);
    }

    #[test]
    fn budget_info_selector_follows_task_info() {
        assert_eq!(crate::syscall::BUDGET_INFO, crate::syscall::TASK_INFO + 1);
        assert_eq!(crate::syscall::ACTIVE_BUDGET.raw(), 0);
    }
}
