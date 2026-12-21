// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 assembler-0

/// Version of the nucleus syscall interface. This is independent of ZXFL's
/// loader handoff version.
/// Version 2 changed the rights required by `thread_config`,
/// `thread_config_task` and `task_create` (ABI-5).
pub const INTERFACE_VERSION: u64 = 2;

bitflags::bitflags! {
    /// Execution policy and checks available from MACHINE_INFO.
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ExecutionFlags: u64 {
        const DEVELOPMENT_ALLOWED = 1 << 0;
        const ROOT_LAYOUT_VALIDATED = 1 << 1;
        const ROOT_BACKING_INITIALIZED = 1 << 2;
        const INSTRUCTION_EXECUTION_PROTECTION = 1 << 3;
        const ROOT_SIGNATURE_VERIFIED = 1 << 4;
        /// Historical IPL self-test result. Use MACHINE_INFO_WINDOW_LIMITS
        /// to query the supported ART window count.
        #[deprecated(note = "query MACHINE_INFO_WINDOW_LIMITS for ART support")]
        const ART_VERIFIED = 1 << 5;
    }
}

/// CPU engine identifier in the CPU_TOPOLOGY interface.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuType(pub u8);

impl CpuType {
    pub const CP: Self = Self(1);
    pub const IFL: Self = Self(2);
    pub const ICF: Self = Self(3);
    pub const ZIIP: Self = Self(4);
    pub const ZAAP: Self = Self(5);
    pub const UNKNOWN: Self = Self(0xFF);

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CP => "CP",
            Self::IFL => "IFL",
            Self::ICF => "ICF",
            Self::ZIIP => "zIIP",
            Self::ZAAP => "zAAP",
            Self::UNKNOWN => "unknown",
            _ => "?",
        }
    }
}

bitflags::bitflags! {
    /// Sources contributing CPU topology evidence.
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct CpuEvidence: u8 {
        const SIGP     = 0x01;
        const STSI     = 0x02;
        const FALLBACK = 0x04;

        const _ = !0;
    }
}

impl CpuEvidence {
    /// Whether STSI established the CPU's container identifiers.
    pub fn has_placement(self) -> bool {
        self.contains(Self::STSI) && !self.contains(Self::FALLBACK)
    }
}

/// Register results of the version 1 MACHINE_INFO call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MachineInfo {
    pub version: u64,
    pub execution: ExecutionFlags,
    pub base_page_bytes: u64,
}

impl MachineInfo {
    pub const fn from_words([version, flags, base_page_bytes]: [u64; 3]) -> Self {
        Self {
            version,
            execution: ExecutionFlags::from_bits_retain(flags),
            base_page_bytes,
        }
    }

    pub const fn words(self) -> [u64; 3] {
        [self.version, self.execution.bits(), self.base_page_bytes]
    }
}

/// CPU counts and BSP index returned by CPU_SUMMARY.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuSummary {
    pub discovered: u16,
    pub online: u16,
    pub bsp: u16,
}

impl CpuSummary {
    pub fn from_words([discovered, online, bsp]: [u64; 3]) -> Option<Self> {
        if online == 0 || online > discovered || bsp >= discovered {
            return None;
        }
        Some(Self {
            discovered: u16::try_from(discovered).ok()?,
            online: u16::try_from(online).ok()?,
            bsp: u16::try_from(bsp).ok()?,
        })
    }

    pub const fn words(self) -> [u64; 3] {
        [self.discovered as u64, self.online as u64, self.bsp as u64]
    }
}

/// STSI container identifiers reported by the loader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuPlacement {
    pub drawer: u8,
    pub book: u8,
    pub socket: u8,
    pub core_group: u8,
    pub smt: u8,
}

/// CPU_TOPOLOGY result for a logical CPU index.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuTopology {
    pub address: u16,
    pub online: bool,
    pub engine: CpuType,
    pub evidence: CpuEvidence,
    pub placement: Option<CpuPlacement>,
}

impl CpuTopology {
    pub fn from_words([flags, placement, reserved]: [u64; 3]) -> Option<Self> {
        let evidence = CpuEvidence::from_bits_retain((flags >> 16) as u8);
        if flags >> 33 != 0 || reserved != 0 || placement >> 40 != 0 {
            return None;
        }
        let [_, _, _, smt, core_group, socket, book, drawer] = placement.to_be_bytes();
        Some(Self {
            address: flags as u16,
            online: flags & (1 << 32) != 0,
            engine: CpuType((flags >> 24) as u8),
            evidence,
            placement: evidence.has_placement().then_some(CpuPlacement {
                drawer,
                book,
                socket,
                core_group,
                smt,
            }),
        })
    }

    pub fn words(self) -> [u64; 3] {
        let flags = u64::from(self.address)
            | (u64::from(self.evidence.bits()) << 16)
            | (u64::from(self.engine.0) << 24)
            | (u64::from(self.online) << 32);
        let placement = self.placement.map_or(0, |ids| {
            u64::from_be_bytes([
                0,
                0,
                0,
                ids.smt,
                ids.core_group,
                ids.socket,
                ids.book,
                ids.drawer,
            ])
        });
        [flags, placement, 0]
    }
}

/// Stop the IPL with `code` (FLT-9). Returns only the refusal status.
#[cfg(feature = "userspace")]
pub fn stop(machine: crate::object::Handle, code: u32) -> crate::status::StatusCode {
    match crate::syscall::call(crate::syscall::MACHINE_STOP, machine, [u64::from(code), 0, 0, 0]) {
        Ok(_) => crate::status::StatusCode::INTERNAL_FAILURE,
        Err(status) => status,
    }
}

#[cfg(test)]
mod stop_tests {
    use crate::crash::{DISABLED_WAIT, MACHINE_STOP, PEER_STOP_FAILED, machine_stop_address};

    #[test]
    fn stop_addresses_are_above_every_terminal_address() {
        let highest_peer = PEER_STOP_FAILED + 2 * u64::from(u16::MAX);
        assert!(machine_stop_address(0) > highest_peer);
        assert!(machine_stop_address(0) > DISABLED_WAIT);
        assert_eq!(machine_stop_address(0x1234), MACHINE_STOP + 0x1234);
        assert_eq!(machine_stop_address(u32::MAX), 0x1_FFFF_FFFF);
    }
}
