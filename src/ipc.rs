// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 assembler-0

//! Big-endian wire records for message-based Port operations.

use crate::object::{Handle, Rights};

pub const MESSAGE_HEADER_BYTES: usize = 32;
pub const MESSAGE_TRANSFER_BYTES: usize = 32;
pub const MESSAGE_WORDS_MAX: usize = 64;
pub const MESSAGE_TRANSFERS_MAX: usize = 4;
pub const MESSAGE_RECORD_MAX_BYTES: usize =
    MESSAGE_HEADER_BYTES + MESSAGE_WORDS_MAX * 8 + MESSAGE_TRANSFERS_MAX * MESSAGE_TRANSFER_BYTES;

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferMode {
    Copy = 0,
    Lend = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageHeader {
    /// Application-defined message label.
    pub label: u64,
    /// Number of following big-endian 64-bit words.
    pub word_count: u32,
    /// Number of following capability-transfer records.
    pub transfer_count: u32,
    /// Kernel-stamped Port badge. Must be zero in a send record.
    pub badge: u64,
    /// Reserved for future versions and required to be zero.
    pub reserved: u64,
}

impl MessageHeader {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; MESSAGE_HEADER_BYTES] =
            bytes.get(..MESSAGE_HEADER_BYTES)?.try_into().ok()?;
        let header = Self {
            label: u64::from_be_bytes(bytes[0..8].try_into().ok()?),
            word_count: u32::from_be_bytes(bytes[8..12].try_into().ok()?),
            transfer_count: u32::from_be_bytes(bytes[12..16].try_into().ok()?),
            badge: u64::from_be_bytes(bytes[16..24].try_into().ok()?),
            reserved: u64::from_be_bytes(bytes[24..32].try_into().ok()?),
        };
        (header.reserved == 0
            && usize::try_from(header.word_count).ok()? <= MESSAGE_WORDS_MAX
            && usize::try_from(header.transfer_count).ok()? <= MESSAGE_TRANSFERS_MAX)
            .then_some(header)
    }

    pub fn encode(self, bytes: &mut [u8]) -> Option<()> {
        self.encoded_len()?;
        let bytes: &mut [u8; MESSAGE_HEADER_BYTES] =
            bytes.get_mut(..MESSAGE_HEADER_BYTES)?.try_into().ok()?;
        bytes[0..8].copy_from_slice(&self.label.to_be_bytes());
        bytes[8..12].copy_from_slice(&self.word_count.to_be_bytes());
        bytes[12..16].copy_from_slice(&self.transfer_count.to_be_bytes());
        bytes[16..24].copy_from_slice(&self.badge.to_be_bytes());
        bytes[24..32].copy_from_slice(&self.reserved.to_be_bytes());
        Some(())
    }

    pub const fn is_valid_send(self) -> bool {
        self.badge == 0 && self.reserved == 0
    }

    pub fn encoded_len(self) -> Option<usize> {
        let words = usize::try_from(self.word_count).ok()?;
        let transfers = usize::try_from(self.transfer_count).ok()?;
        if words > MESSAGE_WORDS_MAX || transfers > MESSAGE_TRANSFERS_MAX || self.reserved != 0 {
            return None;
        }
        MESSAGE_HEADER_BYTES
            .checked_add(words.checked_mul(8)?)?
            .checked_add(transfers.checked_mul(MESSAGE_TRANSFER_BYTES)?)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilityTransfer {
    /// Source capability on send. On receive this holds a COPY handle or the
    /// slot and access-list token returned for LEND.
    pub handle: Handle,
    /// Requested rights, which the kernel must verify against the source.
    pub rights: Rights,
    /// COPY duplicates authority. LEND is valid only on a call.
    pub mode: TransferMode,
    /// Region byte offset for LEND and zero for COPY.
    pub region_offset: u64,
    /// Region byte length for LEND and zero for COPY.
    pub region_length: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LentWindow {
    pub slot: u32,
    pub alet: u32,
}

impl LentWindow {
    pub const fn raw(self) -> u64 {
        ((self.alet as u64) << 32) | self.slot as u64
    }

    /// Decode a LEND transfer from a successfully received record.
    pub fn from_received(transfer: CapabilityTransfer) -> Option<Self> {
        (transfer.mode == TransferMode::Lend && transfer.handle.generation() != 0).then_some(Self {
            slot: transfer.handle.index(),
            alet: transfer.handle.generation(),
        })
    }
}

impl CapabilityTransfer {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; MESSAGE_TRANSFER_BYTES] =
            bytes.get(..MESSAGE_TRANSFER_BYTES)?.try_into().ok()?;
        let rights = Rights::from_bits(u32::from_be_bytes(bytes[8..12].try_into().ok()?))?;
        let mode = match u32::from_be_bytes(bytes[12..16].try_into().ok()?) {
            0 => TransferMode::Copy,
            1 => TransferMode::Lend,
            _ => return None,
        };
        let transfer = Self {
            handle: Handle::from_raw(u64::from_be_bytes(bytes[0..8].try_into().ok()?)),
            rights,
            mode,
            region_offset: u64::from_be_bytes(bytes[16..24].try_into().ok()?),
            region_length: u64::from_be_bytes(bytes[24..32].try_into().ok()?),
        };
        transfer.validate().then_some(transfer)
    }

    pub fn encode(self, bytes: &mut [u8]) -> Option<()> {
        if !self.validate() {
            return None;
        }
        let bytes: &mut [u8; MESSAGE_TRANSFER_BYTES] =
            bytes.get_mut(..MESSAGE_TRANSFER_BYTES)?.try_into().ok()?;
        bytes[0..8].copy_from_slice(&self.handle.raw().to_be_bytes());
        bytes[8..12].copy_from_slice(&self.rights.bits().to_be_bytes());
        bytes[12..16].copy_from_slice(&(self.mode as u32).to_be_bytes());
        bytes[16..24].copy_from_slice(&self.region_offset.to_be_bytes());
        bytes[24..32].copy_from_slice(&self.region_length.to_be_bytes());
        Some(())
    }

    pub fn validate(self) -> bool {
        self.handle.generation() != 0
            && match self.mode {
                TransferMode::Copy => self.region_offset == 0 && self.region_length == 0,
                TransferMode::Lend => {
                    self.region_length != 0
                        && self.region_offset.checked_add(self.region_length).is_some()
                }
            }
    }
}

#[derive(Clone, Copy)]
pub struct MessageView<'a> {
    bytes: &'a [u8],
    header: MessageHeader,
}

impl<'a> MessageView<'a> {
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let header = MessageHeader::decode(bytes)?;
        if bytes.len() != header.encoded_len()? {
            return None;
        }
        let view = Self { bytes, header };
        for transfer in view.transfers() {
            transfer?;
        }
        Some(view)
    }

    pub fn decode_send(bytes: &'a [u8]) -> Option<Self> {
        let message = Self::decode(bytes)?;
        if !message.header.is_valid_send() {
            return None;
        }
        Some(message)
    }

    pub const fn header(self) -> MessageHeader {
        self.header
    }

    pub const fn encoded_len(self) -> usize {
        self.bytes.len()
    }

    pub fn words(self) -> Words<'a> {
        Words {
            bytes: &self.bytes[MESSAGE_HEADER_BYTES..][..self.header.word_count as usize * 8],
            index: 0,
        }
    }

    pub fn transfers(self) -> Transfers<'a> {
        let first = MESSAGE_HEADER_BYTES + self.header.word_count as usize * 8;
        Transfers {
            bytes: &self.bytes[first..],
            index: 0,
            count: self.header.transfer_count as usize,
        }
    }
}

/// Byte length of a reply or receive descriptor (IPC-17).
pub const RECORD_OUTPUT_BYTES: usize = 40;

/// Output buffer and destination slots for a record that the kernel writes:
/// the reply of `port_call_record` and the receive of
/// `port_reply_recv_record`. Encoded as `u64 address; u64 capacity;
/// u32 slot_count; u32 reserved; u32 slots[4]`, all big-endian.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordOutput {
    /// Address of the output buffer.
    pub address: u64,
    /// Byte capacity of the output buffer, at least one header.
    pub capacity: u64,
    /// Destination CSpace indices, one per transfer position.
    pub slots: [u32; MESSAGE_TRANSFERS_MAX],
    /// Number of leading `slots` entries in use.
    pub slot_count: u32,
}

const _: () = assert!(16 + 4 + 4 + 4 * MESSAGE_TRANSFERS_MAX == RECORD_OUTPUT_BYTES);

impl RecordOutput {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; RECORD_OUTPUT_BYTES] =
            bytes.get(..RECORD_OUTPUT_BYTES)?.try_into().ok()?;
        let word = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
        let output = Self {
            address: u64::from_be_bytes(bytes[0..8].try_into().ok()?),
            capacity: u64::from_be_bytes(bytes[8..16].try_into().ok()?),
            slot_count: word(16),
            slots: core::array::from_fn(|position| word(24 + position * 4)),
        };
        (word(20) == 0 && output.is_valid()).then_some(output)
    }

    pub fn encode(self, bytes: &mut [u8]) -> Option<()> {
        if !self.is_valid() {
            return None;
        }
        let bytes: &mut [u8; RECORD_OUTPUT_BYTES] =
            bytes.get_mut(..RECORD_OUTPUT_BYTES)?.try_into().ok()?;
        bytes[0..8].copy_from_slice(&self.address.to_be_bytes());
        bytes[8..16].copy_from_slice(&self.capacity.to_be_bytes());
        bytes[16..20].copy_from_slice(&self.slot_count.to_be_bytes());
        bytes[20..24].fill(0);
        for (position, slot) in self.slots.iter().enumerate() {
            let start = 24 + position * 4;
            bytes[start..start + 4].copy_from_slice(&slot.to_be_bytes());
        }
        Some(())
    }

    pub fn is_valid(self) -> bool {
        self.capacity >= MESSAGE_HEADER_BYTES as u64
            && usize::try_from(self.slot_count).is_ok_and(|count| count <= MESSAGE_TRANSFERS_MAX)
    }

    /// The destination slot of each transfer position, or none beyond
    /// `slot_count`.
    pub fn destinations(self) -> [Option<u32>; MESSAGE_TRANSFERS_MAX] {
        core::array::from_fn(|position| {
            (position < self.slot_count as usize).then_some(self.slots[position])
        })
    }

    /// Whether a reply record of this header fits (IPC-18). A bare header
    /// fits even without a descriptor.
    pub fn fits(output: Option<Self>, header: MessageHeader) -> bool {
        let Some(length) = header.encoded_len() else {
            return false;
        };
        if length == MESSAGE_HEADER_BYTES {
            return true;
        }
        output.is_some_and(|output| {
            length as u64 <= output.capacity && header.transfer_count <= output.slot_count
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageRecord {
    bytes: [u8; MESSAGE_RECORD_MAX_BYTES],
    length: u16,
}

impl MessageRecord {
    pub fn from_send_bytes(bytes: &[u8]) -> Option<Self> {
        MessageView::decode_send(bytes)?;
        let length = u16::try_from(bytes.len()).ok()?;
        let mut record = Self {
            bytes: [0; MESSAGE_RECORD_MAX_BYTES],
            length,
        };
        record.bytes[..bytes.len()].copy_from_slice(bytes);
        Some(record)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }

    pub fn set_received(
        &mut self,
        badge: u64,
        handles: [u64; MESSAGE_TRANSFERS_MAX],
    ) -> Option<()> {
        let header = self.view()?.header();
        let count = usize::try_from(header.transfer_count).ok()?;
        self.bytes[16..24].copy_from_slice(&badge.to_be_bytes());
        let first = MESSAGE_HEADER_BYTES + header.word_count as usize * 8;
        for (position, handle) in handles.into_iter().take(count).enumerate() {
            let start = first + position * MESSAGE_TRANSFER_BYTES;
            self.bytes[start..start + 8].copy_from_slice(&handle.to_be_bytes());
        }
        Some(())
    }

    pub fn view(&self) -> Option<MessageView<'_>> {
        MessageView::decode(self.as_bytes())
    }
}

pub struct Words<'a> {
    bytes: &'a [u8],
    index: usize,
}

impl Iterator for Words<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<Self::Item> {
        let start = self.index.checked_mul(8)?;
        let word = u64::from_be_bytes(self.bytes.get(start..start + 8)?.try_into().ok()?);
        self.index += 1;
        Some(word)
    }
}

pub struct Transfers<'a> {
    bytes: &'a [u8],
    index: usize,
    count: usize,
}

impl Iterator for Transfers<'_> {
    type Item = Option<CapabilityTransfer>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index == self.count {
            return None;
        }
        let start = self.index.checked_mul(MESSAGE_TRANSFER_BYTES)?;
        self.index += 1;
        Some(CapabilityTransfer::decode(
            self.bytes.get(start..start + MESSAGE_TRANSFER_BYTES)?,
        ))
    }
}

/// What a record receive delivered, decoded from its R3 through R6
/// results. A Port also delivers one-way register messages, Signals and
/// faults to a record receive; only a record call fills the output record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordDelivery {
    /// A record call. The record occupies the first `length` bytes of the
    /// output and `token` is its nonzero regular reply token.
    Call { length: usize, token: u64 },
    /// A one-way register message. It carries no reply authority.
    Message { words: [u64; 2], badge: u64 },
    /// A Signal bound to the Port.
    Signal { badge: u64, bits: u64 },
    /// A fault. `token` has `REPLY_TOKEN_BIT` set and `header` holds the
    /// fault words that `PORT_RECV` documents.
    Fault { token: u64, header: [u64; 3] },
}

impl RecordDelivery {
    /// Decode the results of a record receive whose output record is
    /// `output`. Returns `None` for results no kernel delivery produces.
    pub fn decode(output: &[u8], [r3, r4, r5, r6]: [u64; 4]) -> Option<Self> {
        use crate::{
            fault::REPLY_TOKEN_BIT,
            syscall::{PORT_MESSAGE, SIGNAL_LABEL},
        };
        match r6 {
            PORT_MESSAGE => Some(Self::Message {
                words: [r3, r4],
                badge: r5,
            }),
            0 if r3 == SIGNAL_LABEL => Some(Self::Signal { badge: r4, bits: r5 }),
            0 => None,
            token if token & REPLY_TOKEN_BIT != 0 => Some(Self::Fault {
                token,
                header: [r3, r4, r5],
            }),
            token if [r3, r4, r5] == [0; 3] => {
                let header = MessageHeader::decode(output)?;
                let length = header.encoded_len()?;
                MessageView::decode(output.get(..length)?)?;
                Some(Self::Call { length, token })
            }
            _ => None,
        }
    }
}

#[cfg(feature = "userspace")]
use crate::{
    status::StatusCode,
    syscall::{
        PORT_CALL_RECORD, PORT_RECV_RECORD, PORT_REPLY_RECORD, PORT_REPLY_RECV_RECORD,
        REPLY_SEND_RECORD,
    },
};
#[cfg(feature = "userspace")]
use core::marker::PhantomData;

#[cfg(feature = "userspace")]
#[derive(Debug, Eq, PartialEq)]
pub struct ReplyToken {
    raw: u64,
    thread: PhantomData<*mut ()>,
}

#[cfg(feature = "userspace")]
impl ReplyToken {
    pub const fn from_raw(raw: u64) -> Option<Self> {
        if raw == 0 {
            None
        } else {
            Some(Self {
                raw,
                thread: PhantomData,
            })
        }
    }

    pub const fn raw(&self) -> u64 {
        self.raw
    }

    /// Borrow a window from this call's decoded receive record. The kernel
    /// can withdraw it asynchronously on cancellation, timeout or revocation.
    pub fn lend(
        &self,
        transfer: CapabilityTransfer,
    ) -> Result<crate::window::LentWindow<'_>, crate::window::WindowError> {
        crate::window::LentWindow::from_received(self, transfer)
    }
}

#[cfg(feature = "userspace")]
#[derive(Debug, Eq, PartialEq)]
pub struct ReceivedRecord {
    pub length: usize,
    pub reply: ReplyToken,
}

/// The result of a record receive (see `RecordDelivery`). Only `Call`
/// fills the output record; the other kinds leave it as it was.
#[cfg(feature = "userspace")]
#[derive(Debug, Eq, PartialEq)]
pub enum Received {
    /// A record call and its regular reply token.
    Call(ReceivedRecord),
    /// A one-way register message: two words and the sender's badge.
    Message { words: [u64; 2], badge: u64 },
    /// A Signal bound to the Port.
    Signal { badge: u64, bits: u64 },
    /// A fault, answered with `fault_reply` on `token`.
    Fault { token: u64, header: [u64; 3] },
}

#[cfg(feature = "userspace")]
impl Received {
    /// The record call, or `INVALID_ARGUMENT` for any other delivery. A
    /// caller that can receive faults must not discard them this way.
    pub fn call(self) -> Result<ReceivedRecord, StatusCode> {
        match self {
            Self::Call(record) => Ok(record),
            _ => Err(StatusCode::INVALID_ARGUMENT),
        }
    }
}

/// Output buffer and destination slots for a reply record.
#[cfg(feature = "userspace")]
pub struct ReplyBuffer<'a> {
    pub output: &'a mut [u8],
    /// Destination CSpace indices for the reply's transfers, in order.
    pub slots: &'a [u32],
}

/// A delivered reply record. With a `ReplyBuffer`, the record occupies the
/// first `length` bytes of its output and `handles` holds the installed
/// capability of each transfer.
#[cfg(feature = "userspace")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallReply {
    pub label: u64,
    pub word_count: u32,
    pub transfer_count: u32,
    pub length: usize,
    pub handles: [Option<Handle>; MESSAGE_TRANSFERS_MAX],
}

/// A failed record reply. `reply` returns the token when the kernel left
/// the reply available (IPC-18).
#[cfg(feature = "userspace")]
#[derive(Debug, Eq, PartialEq)]
pub struct ReplyError {
    pub status: StatusCode,
    pub reply: Option<ReplyToken>,
}

/// Whether a failed record reply consumed its token or Reply handle.
#[cfg(feature = "userspace")]
pub const fn reply_consumed(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::CALL_CANCELLED | StatusCode::BUFFER_TOO_SMALL | StatusCode::REPLY_CLOSED
    )
}

#[cfg(feature = "userspace")]
fn record_output(buffer: &ReplyBuffer<'_>) -> Result<[u8; RECORD_OUTPUT_BYTES], StatusCode> {
    let slot_count = buffer.slots.len();
    if slot_count > MESSAGE_TRANSFERS_MAX {
        return Err(StatusCode::INVALID_ARGUMENT);
    }
    let mut slots = [0; MESSAGE_TRANSFERS_MAX];
    slots[..slot_count].copy_from_slice(buffer.slots);
    let mut bytes = [0; RECORD_OUTPUT_BYTES];
    RecordOutput {
        address: buffer.output.as_ptr().addr() as u64,
        capacity: buffer.output.len() as u64,
        slots,
        slot_count: slot_count as u32,
    }
    .encode(&mut bytes)
    .ok_or(StatusCode::INVALID_ARGUMENT)?;
    Ok(bytes)
}

/// Call a Port with an IPC-1 send record and return its record reply. A
/// `None` buffer accepts only a reply with no words and no transfers.
/// `deadline_ns` covers delivery and reply; `NO_DEADLINE` waits without one.
#[cfg(feature = "userspace")]
pub fn port_call_record(
    port: Handle,
    record: &[u8],
    deadline_ns: u64,
    reply: Option<ReplyBuffer<'_>>,
) -> Result<CallReply, StatusCode> {
    if MessageView::decode_send(record).is_none() {
        return Err(StatusCode::INVALID_ARGUMENT);
    }
    let descriptor = reply.as_ref().map(record_output).transpose()?;
    let [label, word_count, transfer_count, zero] = super::syscall::call_registers(
        PORT_CALL_RECORD,
        port.raw(),
        [
            record.as_ptr().addr() as u64,
            record.len() as u64,
            deadline_ns,
            descriptor.as_ref().map_or(0, |bytes| bytes.as_ptr().addr() as u64),
        ],
    )?;
    let header = MessageHeader {
        label,
        word_count: u32::try_from(word_count).map_err(|_| StatusCode::INTERNAL_FAILURE)?,
        transfer_count: u32::try_from(transfer_count).map_err(|_| StatusCode::INTERNAL_FAILURE)?,
        badge: 0,
        reserved: 0,
    };
    let length = header.encoded_len().ok_or(StatusCode::INTERNAL_FAILURE)?;
    let mut handles = [None; MESSAGE_TRANSFERS_MAX];
    match reply {
        Some(buffer) => {
            let view = buffer
                .output
                .get(..length)
                .and_then(MessageView::decode)
                .filter(|view| view.header() == header)
                .ok_or(StatusCode::INTERNAL_FAILURE)?;
            for (handle, transfer) in handles.iter_mut().zip(view.transfers()) {
                *handle = Some(transfer.ok_or(StatusCode::INTERNAL_FAILURE)?.handle);
            }
        }
        None if length != MESSAGE_HEADER_BYTES => return Err(StatusCode::INTERNAL_FAILURE),
        None => {}
    }
    if zero != 0 {
        return Err(StatusCode::INTERNAL_FAILURE);
    }
    Ok(CallReply {
        label,
        word_count: header.word_count,
        transfer_count: header.transfer_count,
        length,
        handles,
    })
}

/// Receive on a Port with a record receive. A record call is written to
/// `output` and its transfers are installed in the supplied destination
/// slots. One-way messages, Signals and faults arrive in registers and are
/// returned as their own `Received` kinds (IPC-16). `deadline_ns` follows
/// TIME-1: `NO_DEADLINE` waits without one, and zero polls.
#[cfg(feature = "userspace")]
pub fn port_receive_record(
    port: Handle,
    output: &mut [u8],
    slots: Option<&[u32; 4]>,
    deadline_ns: u64,
) -> Result<Received, StatusCode> {
    let mut encoded_slots = [0; 16];
    if let Some(slots) = slots {
        for (position, slot) in slots.iter().enumerate() {
            let start = position * 4;
            encoded_slots[start..start + 4].copy_from_slice(&slot.to_be_bytes());
        }
    }
    let slot_address = if slots.is_some() {
        encoded_slots.as_ptr().addr() as u64
    } else {
        0
    };
    let registers = super::syscall::call_registers(
        PORT_RECV_RECORD,
        port.raw(),
        [
            output.as_mut_ptr().addr() as u64,
            output.len() as u64,
            slot_address,
            deadline_ns,
        ],
    )?;
    received(output, registers)
}

#[cfg(feature = "userspace")]
fn received(output: &[u8], registers: [u64; 4]) -> Result<Received, StatusCode> {
    Ok(
        match RecordDelivery::decode(output, registers).ok_or(StatusCode::INTERNAL_FAILURE)? {
            RecordDelivery::Call { length, token } => Received::Call(ReceivedRecord {
                length,
                reply: ReplyToken::from_raw(token).ok_or(StatusCode::INTERNAL_FAILURE)?,
            }),
            RecordDelivery::Message { words, badge } => Received::Message { words, badge },
            RecordDelivery::Signal { badge, bits } => Received::Signal { badge, bits },
            RecordDelivery::Fault { token, header } => Received::Fault { token, header },
        },
    )
}

#[cfg(feature = "userspace")]
fn reply_result(reply: ReplyToken, result: Result<[u64; 4], StatusCode>) -> Result<(), ReplyError> {
    match result {
        Ok([0, 0, 0, 0]) => Ok(()),
        Ok(_) => Err(ReplyError {
            status: StatusCode::INTERNAL_FAILURE,
            reply: None,
        }),
        Err(status) => Err(ReplyError {
            status,
            reply: (!reply_consumed(status)).then_some(reply),
        }),
    }
}

/// Reply to a record call with an IPC-1 record. COPY transfers only.
#[cfg(feature = "userspace")]
pub fn port_reply_record(reply: ReplyToken, record: &[u8]) -> Result<(), ReplyError> {
    let result = super::syscall::call_registers(
        PORT_REPLY_RECORD,
        reply.raw(),
        [record.as_ptr().addr() as u64, record.len() as u64, 0, 0],
    );
    reply_result(reply, result)
}

/// Reply to a record call through a detached Reply handle. Success,
/// CALL_CANCELLED and BUFFER_TOO_SMALL consume the handle.
#[cfg(feature = "userspace")]
pub fn reply_send_record(reply: Handle, record: &[u8]) -> Result<(), StatusCode> {
    match super::syscall::call_registers(
        REPLY_SEND_RECORD,
        reply.raw(),
        [record.as_ptr().addr() as u64, record.len() as u64, 0, 0],
    )? {
        [0, 0, 0, 0] => Ok(()),
        _ => Err(StatusCode::INTERNAL_FAILURE),
    }
}

/// Reply to a record call, then receive the next record on the same Port
/// without a deadline. `receive.slots` are the destination indices of the
/// received transfers.
#[cfg(feature = "userspace")]
pub fn port_reply_receive_record(
    reply: ReplyToken,
    record: &[u8],
    port: Handle,
    receive: ReplyBuffer<'_>,
) -> Result<Received, ReplyError> {
    let descriptor = record_output(&receive).map_err(|status| ReplyError {
        status,
        reply: None,
    })?;
    let result = super::syscall::call_registers(
        PORT_REPLY_RECV_RECORD,
        reply.raw(),
        [
            record.as_ptr().addr() as u64,
            record.len() as u64,
            port.raw(),
            descriptor.as_ptr().addr() as u64,
        ],
    );
    match result {
        Ok(registers) => received(receive.output, registers).map_err(|status| ReplyError {
            status,
            reply: None,
        }),
        Err(status) => Err(ReplyError {
            status,
            reply: (!reply_consumed(status)).then_some(reply),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call_record() -> [u8; MESSAGE_HEADER_BYTES + 8] {
        let mut bytes = [0; MESSAGE_HEADER_BYTES + 8];
        MessageHeader {
            label: 7,
            word_count: 1,
            transfer_count: 0,
            badge: 3,
            reserved: 0,
        }
        .encode(&mut bytes)
        .unwrap();
        bytes
    }

    #[test]
    fn a_record_receive_distinguishes_a_one_way_message() {
        use crate::syscall::PORT_MESSAGE;
        // The output keeps an earlier record: a message must not read it.
        let output = call_record();
        assert_eq!(
            RecordDelivery::decode(&output, [1, 2, 9, PORT_MESSAGE]),
            Some(RecordDelivery::Message {
                words: [1, 2],
                badge: 9
            })
        );
        assert_eq!(
            RecordDelivery::decode(&output, [0, 0, 0, 0x40]),
            Some(RecordDelivery::Call {
                length: MESSAGE_HEADER_BYTES + 8,
                token: 0x40
            })
        );
    }

    #[test]
    fn a_record_receive_distinguishes_signals_and_faults() {
        use crate::{fault::REPLY_TOKEN_BIT, syscall::SIGNAL_LABEL};
        let empty = [0; MESSAGE_HEADER_BYTES];
        assert_eq!(
            RecordDelivery::decode(&empty, [SIGNAL_LABEL, 5, 6, 0]),
            Some(RecordDelivery::Signal { badge: 5, bits: 6 })
        );
        let token = REPLY_TOKEN_BIT | 0x80;
        assert_eq!(
            RecordDelivery::decode(&empty, [1, 2, 3, token]),
            Some(RecordDelivery::Fault {
                token,
                header: [1, 2, 3]
            })
        );
    }

    #[test]
    fn a_record_receive_rejects_results_no_delivery_produces() {
        let output = call_record();
        // R6 zero without SIGNAL_LABEL, and a call with nonzero words.
        assert_eq!(RecordDelivery::decode(&output, [1, 0, 0, 0]), None);
        assert_eq!(RecordDelivery::decode(&output, [1, 0, 0, 0x40]), None);
        // A call whose output does not hold a valid record.
        assert_eq!(
            RecordDelivery::decode(&output[..MESSAGE_HEADER_BYTES], [0, 0, 0, 0x40]),
            None
        );
    }

    #[test]
    fn decodes_big_endian_words_and_copy_capabilities() {
        let mut bytes = [0; MESSAGE_HEADER_BYTES + 8 + MESSAGE_TRANSFER_BYTES];
        MessageHeader {
            label: 0x0102_0304_0506_0708,
            word_count: 1,
            transfer_count: 1,
            badge: 0,
            reserved: 0,
        }
        .encode(&mut bytes)
        .unwrap();
        bytes[32..40].copy_from_slice(&0x1112_1314_1516_1718_u64.to_be_bytes());
        CapabilityTransfer {
            handle: Handle::new(7, 9),
            rights: Rights::READ | Rights::QUERY,
            mode: TransferMode::Copy,
            region_offset: 0,
            region_length: 0,
        }
        .encode(&mut bytes[40..])
        .unwrap();

        let message = MessageView::decode(&bytes).unwrap();
        assert_eq!(message.header().label, 0x0102_0304_0506_0708);
        let mut words = message.words();
        assert_eq!(words.next(), Some(0x1112_1314_1516_1718));
        assert_eq!(words.next(), None);
        assert_eq!(
            message.transfers().next().unwrap().unwrap().handle,
            Handle::new(7, 9)
        );
    }

    #[test]
    fn rejects_bad_counts_lengths_modes_and_regions() {
        let mut bytes = [0; MESSAGE_HEADER_BYTES];
        let mut header = MessageHeader {
            label: 0,
            word_count: (MESSAGE_WORDS_MAX + 1) as u32,
            transfer_count: 0,
            badge: 0,
            reserved: 0,
        };
        bytes[8..12].copy_from_slice(&header.word_count.to_be_bytes());
        assert!(MessageView::decode(&bytes).is_none());

        header.word_count = 0;
        header.transfer_count = 0;
        header.encode(&mut bytes).unwrap();
        assert!(MessageView::decode(&bytes[..MESSAGE_HEADER_BYTES - 1]).is_none());
        let mut trailing = [0; MESSAGE_HEADER_BYTES + 1];
        trailing[..MESSAGE_HEADER_BYTES].copy_from_slice(&bytes);
        assert!(MessageView::decode(&trailing).is_none());

        let mut transfer_bytes = [0; MESSAGE_TRANSFER_BYTES];
        let mut transfer = CapabilityTransfer {
            handle: Handle::new(1, 1),
            rights: Rights::READ,
            mode: TransferMode::Copy,
            region_offset: 0,
            region_length: 0,
        };
        transfer.region_length = 1;
        assert!(transfer.encode(&mut transfer_bytes).is_none());
        transfer.mode = TransferMode::Lend;
        transfer.region_offset = u64::MAX;
        assert!(transfer.encode(&mut transfer_bytes).is_none());
        transfer.region_offset = 0;
        transfer.region_length = 4096;
        transfer.encode(&mut transfer_bytes).unwrap();
        assert_eq!(CapabilityTransfer::decode(&transfer_bytes), Some(transfer));
        transfer_bytes[12..16].copy_from_slice(&7_u32.to_be_bytes());
        assert!(CapabilityTransfer::decode(&transfer_bytes).is_none());
    }

    #[test]
    fn record_outputs_round_trip_and_reject_bad_fields() {
        let output = RecordOutput {
            address: 0x0102_0304_0506_0708,
            capacity: MESSAGE_RECORD_MAX_BYTES as u64,
            slots: [9, 8, 7, 6],
            slot_count: 2,
        };
        let mut bytes = [0xff; RECORD_OUTPUT_BYTES];
        output.encode(&mut bytes).unwrap();
        assert_eq!(&bytes[16..24], &[0, 0, 0, 2, 0, 0, 0, 0]);
        assert_eq!(&bytes[24..28], &9_u32.to_be_bytes());
        assert_eq!(RecordOutput::decode(&bytes), Some(output));
        assert_eq!(output.destinations(), [Some(9), Some(8), None, None]);

        let mut reserved = bytes;
        reserved[23] = 1;
        assert!(RecordOutput::decode(&reserved).is_none());
        let mut count = bytes;
        count[19] = 5;
        assert!(RecordOutput::decode(&count).is_none());
        let small = RecordOutput {
            capacity: MESSAGE_HEADER_BYTES as u64 - 1,
            ..output
        };
        assert!(small.encode(&mut bytes).is_none());
        assert!(RecordOutput::decode(&bytes[..RECORD_OUTPUT_BYTES - 1]).is_none());
    }

    #[test]
    fn replies_fit_by_length_and_transfer_count() {
        let header = |word_count, transfer_count| MessageHeader {
            label: 3,
            word_count,
            transfer_count,
            badge: 0,
            reserved: 0,
        };
        let output = RecordOutput {
            address: 0x1000,
            capacity: (MESSAGE_HEADER_BYTES + 8 + MESSAGE_TRANSFER_BYTES) as u64,
            slots: [1, 2, 0, 0],
            slot_count: 1,
        };
        assert!(RecordOutput::fits(None, header(0, 0)));
        assert!(!RecordOutput::fits(None, header(1, 0)));
        assert!(RecordOutput::fits(Some(output), header(1, 1)));
        assert!(!RecordOutput::fits(Some(output), header(2, 1)));
        assert!(!RecordOutput::fits(Some(output), header(0, 2)));
    }

    #[test]
    fn send_headers_cannot_supply_a_badge_or_reserved_data() {
        let mut bytes = [0; MESSAGE_HEADER_BYTES];
        let mut header = MessageHeader {
            label: 1,
            word_count: 0,
            transfer_count: 0,
            badge: 4,
            reserved: 0,
        };
        header.encode(&mut bytes).unwrap();
        assert!(!header.is_valid_send());
        assert!(MessageView::decode_send(&bytes).is_none());
        header.badge = 0;
        header.reserved = 1;
        bytes[16..24].copy_from_slice(&header.badge.to_be_bytes());
        bytes[24..32].copy_from_slice(&header.reserved.to_be_bytes());
        assert!(MessageHeader::decode(&bytes).is_none());
    }
}

/// Raise `SIGNAL_NO_SENDERS_BIT` on the bound `signal` whenever `port` has
/// no send capability left (SIG-7). The Signal needs MANAGE, the Port READ.
#[cfg(feature = "userspace")]
pub fn attach_no_senders(
    signal: crate::object::Handle,
    port: crate::object::Handle,
) -> Result<(), StatusCode> {
    crate::syscall::call(crate::syscall::SIGNAL_SOURCE, signal, [port.raw(), 0, 0, 0]).map(|_| ())
}

/// Detach the source of a bound Signal, of either kind.
#[cfg(feature = "userspace")]
pub fn detach_source(signal: crate::object::Handle) -> Result<(), StatusCode> {
    crate::syscall::call(crate::syscall::SIGNAL_SOURCE, signal, [0; 4]).map(|_| ())
}
