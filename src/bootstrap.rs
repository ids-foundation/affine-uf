// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 assembler-0

use crate::{
    device::CssDeviceInfo,
    object::{Handle, ObjectType},
};

pub const MANIFEST_BYTES: usize = 4096;
pub const HEADER_BYTES: usize = 48;
pub const GRANT_BYTES: usize = 16;
/// The root task's IPL parameters (BOOT-9) occupy the end of the page. The
/// bound is the longest command line the loader hands over, without its NUL.
pub const PARAMETER_BYTES: usize = 511;
pub const PARAMETER_OFFSET: usize = MANIFEST_BYTES - PARAMETER_BYTES;
pub const MAX_GRANTS: usize = (PARAMETER_OFFSET - HEADER_BYTES) / GRANT_BYTES;
const VERSION: u64 = 3;
const IPL_CSS_MAGIC: &[u8; 8] = b"AFNIPLC1";
pub const IPL_DEVICE_BYTES: usize = 24;
pub const MAX_GRANTS_WITH_IPL_DEVICE: usize =
    (PARAMETER_OFFSET - HEADER_BYTES - IPL_DEVICE_BYTES) / GRANT_BYTES;

/// IPL endpoint identity. Acquiring it still requires DeviceInventory authority.
///
/// A manifest can append a 24-byte record after its counted grants.
/// The record contains the eight-byte ASCII tag AFNIPLC1, then big-endian
/// device type (u16), device number (u16), CSS inventory ID (u32), path
/// masks as in CssDeviceInfo::words (u32), and four reserved zero bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IplDevice {
    /// Legacy manifest, non-CSS IPL, or no usable CSS identity in the handoff.
    Unavailable,
    Css {
        /// Loader-reported device type, such as 0x3390.
        device_type: u16,
        device: CssDeviceInfo,
    },
}

impl IplDevice {
    /// Encode the optional record immediately after the counted grants.
    pub fn encode(self) -> Option<[u8; IPL_DEVICE_BYTES]> {
        let Self::Css {
            device_type,
            device,
        } = self
        else {
            return None;
        };
        let [id, number, paths] = device.words();
        let mut bytes = [0; IPL_DEVICE_BYTES];
        bytes[..8].copy_from_slice(IPL_CSS_MAGIC);
        bytes[8..10].copy_from_slice(&device_type.to_be_bytes());
        bytes[10..12].copy_from_slice(&(number as u16).to_be_bytes());
        bytes[12..16].copy_from_slice(&(id as u32).to_be_bytes());
        bytes[16..20].copy_from_slice(&(paths as u32).to_be_bytes());
        Some(bytes)
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.first_chunk::<IPL_DEVICE_BYTES>()?;
        if &bytes[..8] != IPL_CSS_MAGIC || bytes[20..] != [0; 4] {
            return None;
        }
        let device_type = u16::from_be_bytes(bytes[8..10].try_into().ok()?);
        let number = u16::from_be_bytes(bytes[10..12].try_into().ok()?);
        let id = u32::from_be_bytes(bytes[12..16].try_into().ok()?);
        let paths = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
        Some(Self::Css {
            device_type,
            device: CssDeviceInfo::from_words([id.into(), number.into(), paths.into()])?,
        })
    }
}

/// Root image envelope followed by one detached Ed25519 signature and the
/// exact ELF bytes the signature covers.
pub const SIGNED_ROOT_MAGIC: &[u8; 8] = b"AFNROOT1";
pub const ROOT_SIGNATURE_BYTES: usize = 64;

/// Manifest header, version 3.
///
/// `parameter_bytes` is the length of the root task's IPL parameters, which
/// start at `PARAMETER_OFFSET`.
///
/// The root CPU Budgets (BUD-7) occupy `cpu_budget_count` consecutive slots
/// from `first_cpu_budget`, one per logical CPU index in order, all at the
/// generation of `first_cpu_budget`. The slot of a CPU that was not online
/// when the root task started is empty.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub cpu: u16,
    pub grant_count: u16,
    pub first_vacant: u32,
    pub vacant_count: u32,
    pub first_cpu_budget: Handle,
    pub cpu_budget_count: u32,
    pub parameter_bytes: u16,
}

impl Header {
    pub fn encode(self) -> [u8; HEADER_BYTES] {
        let mut bytes = [0; HEADER_BYTES];
        bytes[0..8].copy_from_slice(&VERSION.to_be_bytes());
        bytes[8..16].copy_from_slice(&u64::from(self.cpu).to_be_bytes());
        bytes[16..24].copy_from_slice(&u64::from(self.grant_count).to_be_bytes());
        bytes[24..28].copy_from_slice(&self.first_vacant.to_be_bytes());
        bytes[28..32].copy_from_slice(&self.vacant_count.to_be_bytes());
        bytes[32..40].copy_from_slice(&self.first_cpu_budget.raw().to_be_bytes());
        bytes[40..44].copy_from_slice(&self.cpu_budget_count.to_be_bytes());
        bytes[44..46].copy_from_slice(&self.parameter_bytes.to_be_bytes());
        bytes
    }

    /// The handle of the root CPU Budget for logical CPU `cpu`, if the
    /// manifest describes one.
    pub const fn cpu_budget(&self, cpu: u16) -> Option<Handle> {
        if cpu as u32 >= self.cpu_budget_count {
            return None;
        }
        let first = self.first_cpu_budget;
        match first.index().checked_add(cpu as u32) {
            Some(index) => Some(Handle::new(index, first.generation())),
            None => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Grant {
    kind: u64,
    pub handle: Handle,
}

impl Grant {
    pub const fn new(kind: ObjectType, handle: Handle) -> Self {
        Self {
            kind: kind as u64,
            handle,
        }
    }

    pub const fn kind(self) -> Option<ObjectType> {
        ObjectType::from_raw(self.kind)
    }

    pub fn encode(self) -> [u8; GRANT_BYTES] {
        let mut bytes = [0; GRANT_BYTES];
        bytes[..8].copy_from_slice(&self.kind.to_be_bytes());
        bytes[8..].copy_from_slice(&self.handle.raw().to_be_bytes());
        bytes
    }
}

/// The IPL parameters the nucleus does not consume (BOOT-9): words of
/// printable ASCII separated by single spaces, in the order of the IPL
/// command line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters<'a> {
    text: &'a str,
}

impl<'a> Parameters<'a> {
    pub const fn as_str(&self) -> &'a str {
        self.text
    }

    pub const fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn words(&self) -> impl Iterator<Item = &'a str> {
        // `split` of an empty text yields one empty word.
        self.text.split(' ').filter(|word| !word.is_empty())
    }

    /// The text is words of printable ASCII, single-space separated, with no
    /// space at either end.
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let printable = bytes.iter().all(|byte| matches!(byte, 0x20..=0x7e));
        let spaced = !bytes.starts_with(b" ")
            && !bytes.ends_with(b" ")
            && !bytes.windows(2).any(|pair| pair == b"  ");
        if !printable || !spaced {
            return None;
        }
        Some(Self {
            text: core::str::from_utf8(bytes).ok()?,
        })
    }
}

pub struct Manifest<'a> {
    pub header: Header,
    entries: &'a [[u8; GRANT_BYTES]],
    ipl_device: IplDevice,
    parameters: Parameters<'a>,
}

impl<'a> Manifest<'a> {
    pub fn parse(bytes: &'a [u8; MANIFEST_BYTES]) -> Option<Self> {
        let (header, entries) = bytes.split_first_chunk::<HEADER_BYTES>()?;
        if read_u64(header, 0) != VERSION || header[46..] != [0; 2] {
            return None;
        }
        let header = Header {
            cpu: u16::try_from(read_u64(header, 8)).ok()?,
            grant_count: u16::try_from(read_u64(header, 16)).ok()?,
            first_vacant: u32::from_be_bytes(header[24..28].try_into().ok()?),
            vacant_count: u32::from_be_bytes(header[28..32].try_into().ok()?),
            first_cpu_budget: Handle::from_raw(read_u64(header, 32)),
            cpu_budget_count: u32::from_be_bytes(header[40..44].try_into().ok()?),
            parameter_bytes: u16::from_be_bytes(header[44..46].try_into().ok()?),
        };
        header.first_vacant.checked_add(header.vacant_count)?;
        header
            .first_cpu_budget
            .index()
            .checked_add(header.cpu_budget_count)?;

        let (entries, area) = entries.split_at(PARAMETER_OFFSET - HEADER_BYTES);
        let (text, unused) = area.split_at_checked(usize::from(header.parameter_bytes))?;
        if unused.iter().any(|&byte| byte != 0) {
            return None;
        }
        let parameters = Parameters::parse(text)?;
        let (entries, trailer) =
            entries.split_at_checked(usize::from(header.grant_count) * GRANT_BYTES)?;
        let (entries, _) = entries.as_chunks::<GRANT_BYTES>();
        let ipl_device = IplDevice::decode(trailer).unwrap_or(IplDevice::Unavailable);
        Some(Self {
            header,
            entries,
            ipl_device,
            parameters,
        })
    }

    /// The IPL parameters the nucleus did not consume (BOOT-9).
    pub const fn parameters(&self) -> Parameters<'a> {
        self.parameters
    }

    pub const fn ipl_device(&self) -> IplDevice {
        self.ipl_device
    }

    pub fn grants(&self) -> impl ExactSizeIterator<Item = Grant> + '_ {
        self.entries.iter().map(|entry| Grant {
            kind: read_u64(entry, 0),
            handle: Handle::from_raw(read_u64(entry, 8)),
        })
    }
}

fn read_u64(bytes: &[u8], start: usize) -> u64 {
    u64::from_be_bytes(core::array::from_fn(|index| bytes[start + index]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_manifest_with_all_grants_has_no_ipl_device() {
        let mut bytes = [0; MANIFEST_BYTES];
        bytes[..HEADER_BYTES].copy_from_slice(
            &Header {
                cpu: 0,
                grant_count: MAX_GRANTS as u16,
                first_vacant: 255,
                vacant_count: 1,
                first_cpu_budget: Handle::new(300, 1),
                cpu_budget_count: 4,
                parameter_bytes: 0,
            }
            .encode(),
        );
        let manifest = Manifest::parse(&bytes).unwrap();
        assert_eq!(manifest.grants().len(), MAX_GRANTS);
        assert_eq!(manifest.ipl_device(), IplDevice::Unavailable);
    }

    #[test]
    fn ipl_extension_follows_counted_grants_and_is_optional() {
        let mut bytes = [0; MANIFEST_BYTES];
        let count = MAX_GRANTS_WITH_IPL_DEVICE;
        bytes[..HEADER_BYTES].copy_from_slice(
            &Header {
                cpu: 0,
                grant_count: count as u16,
                first_vacant: 255,
                vacant_count: 1,
                first_cpu_budget: Handle::new(300, 1),
                cpu_budget_count: 4,
                parameter_bytes: 0,
            }
            .encode(),
        );
        let end = HEADER_BYTES + count * GRANT_BYTES;
        let handle = Handle::from_raw(12);
        bytes[end - GRANT_BYTES..end]
            .copy_from_slice(&Grant::new(ObjectType::Region, handle).encode());
        assert_eq!(
            Manifest::parse(&bytes).unwrap().ipl_device(),
            IplDevice::Unavailable
        );

        let ipl = IplDevice::Css {
            device_type: 0x3390,
            device: CssDeviceInfo {
                set: 2,
                subchannel: 0,
                device_number: 0x0100,
                installed_paths: 0x80,
                available_paths: 0x10,
                operational_paths: 0x08,
            },
        };
        bytes[end..end + IPL_DEVICE_BYTES].copy_from_slice(&ipl.encode().unwrap());
        let manifest = Manifest::parse(&bytes).unwrap();
        assert_eq!(manifest.ipl_device(), ipl);
        assert_eq!(manifest.grants().len(), count);
        assert_eq!(manifest.grants().last().unwrap().handle, handle);
        bytes[end + 12] = 0xff;
        assert_eq!(
            Manifest::parse(&bytes).unwrap().ipl_device(),
            IplDevice::Unavailable
        );
    }

    #[test]
    fn cpu_budgets_are_consecutive_and_reserved_bytes_are_zero() {
        let header = Header {
            cpu: 2,
            grant_count: 0,
            first_vacant: 10,
            vacant_count: 4,
            first_cpu_budget: Handle::new(300, 7),
            cpu_budget_count: 3,
            parameter_bytes: 0,
        };
        let mut bytes = [0; MANIFEST_BYTES];
        bytes[..HEADER_BYTES].copy_from_slice(&header.encode());
        let parsed = Manifest::parse(&bytes).unwrap().header;
        assert_eq!(parsed, header);
        assert_eq!(parsed.cpu_budget(0), Some(Handle::new(300, 7)));
        assert_eq!(parsed.cpu_budget(2), Some(Handle::new(302, 7)));
        assert_eq!(parsed.cpu_budget(3), None);
        bytes[47] = 1;
        assert!(Manifest::parse(&bytes).is_none());
        bytes[47] = 0;
        bytes[32..40].copy_from_slice(&Handle::new(u32::MAX, 1).raw().to_be_bytes());
        assert!(Manifest::parse(&bytes).is_none());
    }

    fn with_parameters(text: &[u8]) -> [u8; MANIFEST_BYTES] {
        let mut bytes = [0; MANIFEST_BYTES];
        bytes[..HEADER_BYTES].copy_from_slice(
            &Header {
                cpu: 0,
                grant_count: 0,
                first_vacant: 1,
                vacant_count: 1,
                first_cpu_budget: Handle::new(300, 1),
                cpu_budget_count: 1,
                parameter_bytes: text.len() as u16,
            }
            .encode(),
        );
        bytes[PARAMETER_OFFSET..PARAMETER_OFFSET + text.len()].copy_from_slice(text);
        bytes
    }

    #[test]
    fn parameters_are_single_spaced_words_at_the_end_of_the_page() {
        let bytes = with_parameters(b"console=ttyS0 root=a=b x");
        let parameters = Manifest::parse(&bytes).unwrap().parameters();
        assert_eq!(parameters.as_str(), "console=ttyS0 root=a=b x");
        assert!(parameters.words().eq(["console=ttyS0", "root=a=b", "x"]));
        let bytes = with_parameters(b"");
        let parameters = Manifest::parse(&bytes).unwrap().parameters();
        assert!(parameters.is_empty() && parameters.words().next().is_none());
        let longest = [b'a'; PARAMETER_BYTES];
        let bytes = with_parameters(&longest);
        assert_eq!(
            Manifest::parse(&bytes).unwrap().parameters().as_str().len(),
            PARAMETER_BYTES
        );
        assert_eq!(PARAMETER_OFFSET + PARAMETER_BYTES, MANIFEST_BYTES);
    }

    #[test]
    fn malformed_parameters_are_rejected() {
        for text in [
            &b" a"[..],
            b"a ",
            b"a  b",
            b"a\tb",
            b"a\xffb",
            b"a\x7fb",
            b"a\nb",
        ] {
            assert!(Manifest::parse(&with_parameters(text)).is_none(), "{text:?}");
        }
        // The length may not exceed the area, and bytes after it are zero.
        let mut bytes = with_parameters(b"abc");
        bytes[PARAMETER_OFFSET + 3] = b'd';
        assert!(Manifest::parse(&bytes).is_none());
        let mut bytes = with_parameters(b"abc");
        bytes[44..46].copy_from_slice(&(PARAMETER_BYTES as u16 + 1).to_be_bytes());
        assert!(Manifest::parse(&bytes).is_none());
        // Grants cannot reach into the parameter area.
        let mut bytes = with_parameters(b"abc");
        bytes[16..24].copy_from_slice(&((MAX_GRANTS + 1) as u64).to_be_bytes());
        assert!(Manifest::parse(&bytes).is_none());
    }
}
