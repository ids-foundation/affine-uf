// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 assembler-0

#[repr(u64)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceInterface {
    ChannelSubsystem = 1,
}

bitflags::bitflags! {
    /// Submission modes exposed by this kernel for a guest-visible endpoint.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct DeviceModes: u64 {
        const CSS_COMMAND = 1 << 0;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceInfo {
    pub interface: DeviceInterface,
    pub modes: DeviceModes,
}

impl DeviceInfo {
    pub const fn words(self) -> [u64; 3] {
        [self.interface as u64, self.modes.bits(), 0]
    }

    pub const fn from_words([interface, modes, _]: [u64; 3]) -> Option<Self> {
        let interface = match interface {
            1 => DeviceInterface::ChannelSubsystem,
            _ => return None,
        };
        Some(Self {
            interface,
            modes: DeviceModes::from_bits_retain(modes),
        })
    }
}

/// Information captured by STORE SUBCHANNEL when an I/O Device was discovered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CssDeviceInfo {
    pub set: u8,
    pub subchannel: u16,
    pub device_number: u16,
    pub installed_paths: u8,
    pub available_paths: u8,
    pub operational_paths: u8,
}

/// The result of one bounded subchannel scan. A vacant batch returns the
/// next cursor in R5 with R3 and R4 zero. All zeroes mark the end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CssScan {
    Device(CssDeviceInfo),
    Continue(u32),
    End,
}

impl CssScan {
    pub const END_CURSOR: u32 = 1 << 18;

    pub const fn words(self) -> [u64; 3] {
        match self {
            Self::Device(info) => {
                let [id, number, paths] = info.words();
                [id, number | (1 << 16), paths]
            }
            Self::Continue(cursor) => [0, 0, cursor as u64],
            Self::End => [0; 3],
        }
    }

    pub const fn from_words([id, number, paths]: [u64; 3]) -> Option<Self> {
        if number & (1 << 16) != 0 {
            return match CssDeviceInfo::from_words([id, number & !(1 << 16), paths]) {
                Some(info) => Some(Self::Device(info)),
                None => None,
            };
        }
        match (id, number, paths) {
            (0, 0, 0) => Some(Self::End),
            (0, 0, next) if next < Self::END_CURSOR as u64 => Some(Self::Continue(next as u32)),
            _ => None,
        }
    }
}

impl CssDeviceInfo {
    pub const fn id(self) -> u32 {
        ((self.set as u32) << 16) | self.subchannel as u32
    }

    pub const fn words(self) -> [u64; 3] {
        [
            self.id() as u64,
            self.device_number as u64,
            ((self.installed_paths as u64) << 16)
                | ((self.available_paths as u64) << 8)
                | self.operational_paths as u64,
        ]
    }

    pub const fn from_words([id, device, paths]: [u64; 3]) -> Option<Self> {
        if id >> 18 != 0 || device >> 16 != 0 || paths >> 24 != 0 {
            return None;
        }
        Some(Self {
            set: (id >> 16) as u8,
            subchannel: id as u16,
            device_number: device as u16,
            installed_paths: (paths >> 16) as u8,
            available_paths: (paths >> 8) as u8,
            operational_paths: paths as u8,
        })
    }
}

/// Read the SENSE ID response from a CSS device.
pub const CSS_SENSE_ID: u64 = 1;
/// Write one EBCDIC record to an identified 1052 or 3215 console.
pub const CSS_CONSOLE_WRITE: u64 = 2;
pub const CONSOLE_WRITE_MAX: usize = 256;

/// A bound Port uses this bit to indicate that TRANSFER_QUERY can be read.
pub const DEVICE_COMPLETE: u64 = 1;
/// Unsolicited status is available through DEVICE_EVENTS.
pub const DEVICE_ATTENTION: u64 = 2;

/// Read one 3390 ECKD data record into a device-write DMA binding.
pub const CSS_ECKD_READ: u64 = 3;
/// Read consecutive equal-sized records on one 3390 track.
pub const CSS_ECKD_READ_RECORDS: u64 = 4;
/// A 3270 Erase/Write. The buffer starts with the Write Control Character.
pub const CSS_3270_ERASE_WRITE: u64 = 5;
/// A 3270 Read Modified. Supply the maximum count and query into a user buffer.
pub const CSS_3270_READ_MODIFIED: u64 = 6;
pub const CSS_3270_MAX: usize = 3072;
/// Read one CTC record. Supply a maximum count and collect into a user buffer.
pub const CSS_CTC_READ: u64 = 7;
/// Write one CTC record from the caller's buffer.
pub const CSS_CTC_WRITE: u64 = 8;
/// Select extended mode on an identified CTC adapter.
pub const CSS_CTC_SET_EXTENDED: u64 = 9;
/// Read one 3390 record's key followed by its data, into a device-write DMA binding.
pub const CSS_ECKD_READ_KEY_DATA: u64 = 10;
pub const CSS_CTC_MAX: usize = 3072;
/// Write the data of consecutive existing records on one 3390 track from a
/// device-read DMA binding. Requires `Rights::MEDIUM_WRITE`.
pub const CSS_ECKD_WRITE: u64 = 11;
/// Write the key and data of consecutive existing records on one 3390 track.
/// Requires `Rights::MEDIUM_WRITE`.
pub const CSS_ECKD_WRITE_KEY_DATA: u64 = 12;
/// Format-write records on one 3390 track and erase the rest of the track.
/// Requires `Rights::MEDIUM_WRITE`.
pub const CSS_ECKD_FORMAT: u64 = 13;
/// A 3270 Write: the screen keeps what the data stream does not change. The
/// buffer starts with the Write Control Character.
pub const CSS_3270_WRITE: u64 = 14;

/// True for the CSS operations that change data stored on the medium.
pub const fn css_operation_writes_medium(operation: u64) -> bool {
    matches!(
        operation,
        CSS_ECKD_WRITE | CSS_ECKD_WRITE_KEY_DATA | CSS_ECKD_FORMAT
    )
}

/// Unit status observed without a solicited command.
pub const CSS_STATUS_ATTENTION: u64 = 0x80;
pub const CSS_STATUS_DEVICE_END: u64 = 0x04;
/// DMA binding directions for `device_map_dma`: the device writes memory,
/// the device reads memory, or both.
pub const DMA_FROM_DEVICE: u64 = 1;
pub const DMA_TO_DEVICE: u64 = 2;
pub const DMA_BIDIRECTIONAL: u64 = DMA_FROM_DEVICE | DMA_TO_DEVICE;
pub const CSS_DMA_MAX: u64 = u16::MAX as u64;
/// The most records one 3390 request can name. The kernel builds each
/// request's channel program in one 4 KiB staging frame: two setup CCWs, at
/// most two CCWs, one 8-byte count field and one repeated IDAW per record,
/// the IDAWs for a full DMA binding, and the fixed parameter and sense
/// areas. 121 is the largest count that fits; the nucleus asserts it.
pub const CSS_ECKD_MAX_RECORDS: u8 = 121;
/// Size of the failure record `transfer_query` returns for a 3390 request.
pub const CSS_ECKD_FAILURE_BYTES: usize = EckdFailure::BYTES;

/// A half-open range of conventional 3390 tracks, numbered cylinder * 15 + head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EckdExtent {
    first: u32,
    end: u32,
}

impl EckdExtent {
    pub const fn new(first: u32, tracks: u32) -> Option<Self> {
        if let Some(end) = first.checked_add(tracks)
            && tracks != 0
            && end <= 32768 * 15
        {
            Some(Self { first, end })
        } else {
            None
        }
    }

    pub const fn first(self) -> u32 {
        self.first
    }

    pub const fn tracks(self) -> u32 {
        self.end - self.first
    }

    pub const fn contains(self, other: Self) -> bool {
        self.first <= other.first && other.end <= self.end
    }

    pub const fn contains_track(self, cylinder: u16, head: u8) -> bool {
        let track = cylinder as u32 * 15 + head as u32;
        head < 15 && self.first <= track && track < self.end
    }
}

/// A single-record 3390 read. The cylinder is restricted to the
/// conventional address format and the head is in 0..15.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EckdRead {
    pub binding: u64,
    pub offset: u64,
    pub cylinder: u16,
    pub head: u8,
    pub record: u8,
    pub count: u16,
}

impl EckdRead {
    pub const BYTES: usize = 24;

    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut bytes = [0; Self::BYTES];
        bytes[..8].copy_from_slice(&self.binding.to_be_bytes());
        bytes[8..16].copy_from_slice(&self.offset.to_be_bytes());
        bytes[16..18].copy_from_slice(&self.cylinder.to_be_bytes());
        bytes[18] = self.head;
        bytes[19] = self.record;
        bytes[20..22].copy_from_slice(&self.count.to_be_bytes());
        bytes
    }

    pub fn decode(bytes: [u8; Self::BYTES]) -> Option<Self> {
        let read = Self {
            binding: u64::from_be_bytes(bytes[..8].try_into().unwrap()),
            offset: u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
            cylinder: u16::from_be_bytes([bytes[16], bytes[17]]),
            head: bytes[18],
            record: bytes[19],
            count: u16::from_be_bytes([bytes[20], bytes[21]]),
        };
        (read.cylinder < 0x8000
            && read.head < 15
            && read.record != 0
            && read.count != 0
            && bytes[22..] == [0; 2])
            .then_some(read)
    }
}

/// Operation 4 uses the single-record layout with a record count in byte 22.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EckdReadRecords {
    pub read: EckdRead,
    pub records: u8,
}

impl EckdReadRecords {
    pub fn encode(self) -> [u8; EckdRead::BYTES] {
        let mut bytes = self.read.encode();
        bytes[22] = self.records;
        bytes
    }

    pub fn decode(mut bytes: [u8; EckdRead::BYTES]) -> Option<Self> {
        let records = core::mem::replace(&mut bytes[22], 0);
        let request = Self {
            read: EckdRead::decode(bytes)?,
            records,
        };
        request.total_bytes().map(|_| request)
    }

    pub fn total_bytes(self) -> Option<u16> {
        Self::checked_total(self.read.record, self.read.count, self.records)
    }

    pub fn checked_total(record: u8, count: u16, records: u8) -> Option<u16> {
        if record == 0 || count == 0 || !(1..=CSS_ECKD_MAX_RECORDS).contains(&records) {
            return None;
        }
        record.checked_add(records - 1)?;
        count.checked_mul(u16::from(records))
    }
}

/// The update writes, operations 11 and 12. `count` is the per-record data
/// length (operation 11) or key plus data length (operation 12).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EckdWrite {
    pub binding: u64,
    pub offset: u64,
    pub cylinder: u16,
    pub head: u8,
    pub record: u8,
    pub count: u16,
    pub records: u8,
}

impl EckdWrite {
    pub const BYTES: usize = 24;

    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut bytes = [0; Self::BYTES];
        bytes[..8].copy_from_slice(&self.binding.to_be_bytes());
        bytes[8..16].copy_from_slice(&self.offset.to_be_bytes());
        bytes[16..18].copy_from_slice(&self.cylinder.to_be_bytes());
        bytes[18] = self.head;
        bytes[19] = self.record;
        bytes[20..22].copy_from_slice(&self.count.to_be_bytes());
        bytes[22] = self.records;
        bytes
    }

    pub fn decode(bytes: [u8; Self::BYTES]) -> Option<Self> {
        let write = Self {
            binding: u64::from_be_bytes(bytes[..8].try_into().unwrap()),
            offset: u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
            cylinder: u16::from_be_bytes([bytes[16], bytes[17]]),
            head: bytes[18],
            record: bytes[19],
            count: u16::from_be_bytes([bytes[20], bytes[21]]),
            records: bytes[22],
        };
        (write.cylinder < 0x8000 && write.head < 15 && bytes[23] == 0 && write.total_bytes().is_some())
            .then_some(write)
    }

    /// The source bytes the request reads from its binding.
    pub fn total_bytes(self) -> Option<u16> {
        EckdReadRecords::checked_total(self.record, self.count, self.records)
    }
}

/// Format write, operation 13. Every record has the same key and data
/// length. Without key and data bytes the binding and offset are zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EckdFormat {
    pub binding: u64,
    pub offset: u64,
    pub cylinder: u16,
    pub head: u8,
    pub record: u8,
    pub data_length: u16,
    pub records: u8,
    pub key_length: u8,
}

impl EckdFormat {
    pub const BYTES: usize = 24;

    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut bytes = [0; Self::BYTES];
        bytes[..8].copy_from_slice(&self.binding.to_be_bytes());
        bytes[8..16].copy_from_slice(&self.offset.to_be_bytes());
        bytes[16..18].copy_from_slice(&self.cylinder.to_be_bytes());
        bytes[18] = self.head;
        bytes[19] = self.record;
        bytes[20..22].copy_from_slice(&self.data_length.to_be_bytes());
        bytes[22] = self.records;
        bytes[23] = self.key_length;
        bytes
    }

    pub fn decode(bytes: [u8; Self::BYTES]) -> Option<Self> {
        let format = Self {
            binding: u64::from_be_bytes(bytes[..8].try_into().unwrap()),
            offset: u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
            cylinder: u16::from_be_bytes([bytes[16], bytes[17]]),
            head: bytes[18],
            record: bytes[19],
            data_length: u16::from_be_bytes([bytes[20], bytes[21]]),
            records: bytes[22],
            key_length: bytes[23],
        };
        let total = format.total_bytes()?;
        let bound = if total == 0 {
            format.binding == 0 && format.offset == 0
        } else {
            format.binding != 0
        };
        (format.cylinder < 0x8000 && format.head < 15 && bound).then_some(format)
    }

    /// Key and data bytes of one record.
    pub fn record_bytes(self) -> Option<u16> {
        u16::try_from(u32::from(self.key_length) + u32::from(self.data_length)).ok()
    }

    /// The source bytes the request reads from its binding.
    pub fn total_bytes(self) -> Option<u16> {
        if self.record == 0 || !(1..=CSS_ECKD_MAX_RECORDS).contains(&self.records) {
            return None;
        }
        self.record.checked_add(self.records - 1)?;
        self.record_bytes()?.checked_mul(u16::from(self.records))
    }
}

/// The record `transfer_query` returns with `device_error` for a 3390
/// request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EckdFailure {
    pub unit_status: u8,
    pub channel_status: u8,
    /// The request record whose command ended the chain, counted from zero.
    pub record: Option<u8>,
    pub sense: [u8; 32],
    pub sense_count: u8,
}

impl EckdFailure {
    pub const BYTES: usize = 40;
    pub const NO_RECORD: u8 = 255;

    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut bytes = [0; Self::BYTES];
        bytes[0] = self.unit_status;
        bytes[1] = self.channel_status;
        bytes[2] = self.record.unwrap_or(Self::NO_RECORD);
        bytes[3] = self.sense_count;
        let count = usize::from(self.sense_count.min(32));
        bytes[8..8 + count].copy_from_slice(&self.sense[..count]);
        bytes
    }

    pub fn decode(bytes: [u8; Self::BYTES]) -> Option<Self> {
        let sense_count = bytes[3];
        if sense_count > 32
            || bytes[4..8] != [0; 4]
            || bytes[8 + usize::from(sense_count)..].iter().any(|&byte| byte != 0)
        {
            return None;
        }
        let mut sense = [0; 32];
        sense.copy_from_slice(&bytes[8..]);
        Some(Self {
            unit_status: bytes[0],
            channel_status: bytes[1],
            record: (bytes[2] != Self::NO_RECORD).then_some(bytes[2]),
            sense,
            sense_count,
        })
    }

    /// The valid sense bytes.
    pub fn sense(&self) -> &[u8] {
        &self.sense[..usize::from(self.sense_count.min(32))]
    }
}

#[cfg(feature = "userspace")]
use crate::{object::Handle, status::StatusCode, syscall::DEVICE_QUERY};

/// Read the endpoint's guest-visible interface and supported submission modes.
#[cfg(feature = "userspace")]
pub fn query(device: Handle) -> Result<DeviceInfo, StatusCode> {
    let words = crate::syscall::call(DEVICE_QUERY, device, [0; 4])?;
    DeviceInfo::from_words(words).ok_or(StatusCode::UNSUPPORTED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extents_can_only_attenuate_and_include_the_last_conventional_track() {
        let parent = EckdExtent::new(14, 3).unwrap();
        assert!(parent.contains(EckdExtent::new(15, 1).unwrap()));
        assert!(!parent.contains(EckdExtent::new(13, 3).unwrap()));
        assert!(parent.contains_track(1, 1));
        assert!(!parent.contains_track(1, 2));
        assert!(!parent.contains_track(0, 15));
        assert!(
            EckdExtent::new(32768 * 15 - 1, 1)
                .unwrap()
                .contains_track(32767, 14)
        );
        assert!(EckdExtent::new(32768 * 15 - 1, 2).is_none());
        assert!(EckdExtent::new(0, 0).is_none());
    }

    #[test]
    fn batches_preserve_single_record_layout_and_bound_count_and_length() {
        let batch = EckdReadRecords {
            read: EckdRead {
                binding: 2,
                offset: 5,
                cylinder: 0,
                head: 0,
                record: 4,
                count: 4096,
            },
            records: 2,
        };
        let encoded = batch.encode();
        assert_eq!(EckdReadRecords::decode(encoded), Some(batch));
        assert!(EckdRead::decode(encoded).is_none());
        assert_eq!(batch.total_bytes(), Some(8192));
        let mut invalid = encoded;
        invalid[23] = 1;
        assert!(EckdReadRecords::decode(invalid).is_none());
        assert!(EckdReadRecords::checked_total(255, 16, 2).is_none());
        assert!(EckdReadRecords::checked_total(1, 4096, 16).is_none());
        assert!(EckdReadRecords::checked_total(1, 16, CSS_ECKD_MAX_RECORDS).is_some());
        assert!(EckdReadRecords::checked_total(1, 16, CSS_ECKD_MAX_RECORDS + 1).is_none());
        assert!(EckdReadRecords::checked_total(1, 16, 0).is_none());
    }

    #[test]
    fn writes_encode_big_endian_and_bound_records() {
        let write = EckdWrite {
            binding: 0x0102_0304_0506_0708,
            offset: 9,
            cylinder: 0x0123,
            head: 14,
            record: 2,
            count: 0x1000,
            records: 3,
        };
        let bytes = write.encode();
        assert_eq!(bytes[..8], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(bytes[16..24], [0x01, 0x23, 14, 2, 0x10, 0x00, 3, 0]);
        assert_eq!(EckdWrite::decode(bytes), Some(write));
        assert_eq!(write.total_bytes(), Some(0x3000));
        for (index, value) in [(23, 1), (22, 0), (19, 0), (18, 15), (16, 0x80)] {
            let mut invalid = bytes;
            invalid[index] = value;
            assert!(EckdWrite::decode(invalid).is_none(), "byte {index}");
        }
        let mut zero_count = bytes;
        zero_count[20..22].copy_from_slice(&[0, 0]);
        assert!(EckdWrite::decode(zero_count).is_none());
        let past_record = EckdWrite { record: 254, ..write };
        assert!(EckdWrite::decode(past_record.encode()).is_none());
        let too_large = EckdWrite { count: 0x8000, records: 2, ..write };
        assert!(EckdWrite::decode(too_large.encode()).is_none());
        assert!(css_operation_writes_medium(CSS_ECKD_WRITE));
        assert!(css_operation_writes_medium(CSS_ECKD_WRITE_KEY_DATA));
        assert!(css_operation_writes_medium(CSS_ECKD_FORMAT));
        assert!(!css_operation_writes_medium(CSS_ECKD_READ));
        assert!(!css_operation_writes_medium(CSS_CTC_WRITE));
    }

    #[test]
    fn formats_carry_key_and_data_lengths_and_need_a_binding_for_bytes() {
        let format = EckdFormat {
            binding: 7,
            offset: 0,
            cylinder: 1,
            head: 2,
            record: 1,
            data_length: 1024,
            records: 3,
            key_length: 4,
        };
        let bytes = format.encode();
        assert_eq!(bytes[16..24], [0, 1, 2, 1, 0x04, 0x00, 3, 4]);
        assert_eq!(EckdFormat::decode(bytes), Some(format));
        assert_eq!(format.total_bytes(), Some(3 * 1028));
        let empty = EckdFormat {
            binding: 0,
            offset: 0,
            data_length: 0,
            key_length: 0,
            ..format
        };
        assert_eq!(EckdFormat::decode(empty.encode()), Some(empty));
        assert!(EckdFormat::decode(EckdFormat { binding: 7, ..empty }.encode()).is_none());
        assert!(EckdFormat::decode(EckdFormat { binding: 0, ..format }.encode()).is_none());
        assert!(EckdFormat::decode(EckdFormat { offset: 1, ..empty }.encode()).is_none());
        assert!(EckdFormat::decode(EckdFormat { record: 0, ..format }.encode()).is_none());
        assert!(EckdFormat::decode(EckdFormat { records: 0, ..format }.encode()).is_none());
        let overflow = EckdFormat {
            data_length: u16::MAX,
            key_length: 1,
            records: 1,
            ..format
        };
        assert!(EckdFormat::decode(overflow.encode()).is_none());
    }

    #[test]
    fn failure_records_round_trip_and_reject_stray_bytes() {
        let mut sense = [0; 32];
        sense[..3].copy_from_slice(&[0x80, 0x08, 0x01]);
        let failure = EckdFailure {
            unit_status: 0x0E,
            channel_status: 0,
            record: Some(2),
            sense,
            sense_count: 24,
        };
        let bytes = failure.encode();
        assert_eq!(bytes[..4], [0x0E, 0, 2, 24]);
        assert_eq!(bytes[8..11], [0x80, 0x08, 0x01]);
        assert_eq!(EckdFailure::decode(bytes), Some(failure));
        assert_eq!(failure.sense().len(), 24);
        let none = EckdFailure {
            record: None,
            sense_count: 0,
            sense: [0; 32],
            ..failure
        };
        assert_eq!(none.encode()[2], EckdFailure::NO_RECORD);
        assert_eq!(EckdFailure::decode(none.encode()), Some(none));
        let mut stray = none.encode();
        stray[8] = 1;
        assert!(EckdFailure::decode(stray).is_none());
        let mut count = bytes;
        count[3] = 33;
        assert!(EckdFailure::decode(count).is_none());
    }
}
