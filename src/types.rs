//! Command and response types for the binary protocol.

use crate::MAX_LORA_PAYLOAD;
use heapless::Vec;

/// Command IDs (host -> device).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandId {
    /// Get firmware version.
    GetVersion = 0x01,
    /// Reboot the device.
    Reboot = 0x03,
    /// Transmit data over LoRa.
    LoraTx = 0x10,
    /// Set the LoRa spreading factor (7-12).
    SetSpreadingFactor = 0x11,
    /// Read the active radio configuration.
    GetRadioConfig = 0x12,
    /// Read a World Box's status. A plain radio answers `InvalidCommand`,
    /// which is how the app tells the two apart.
    GetBoxStatus = 0x20,
}

impl CommandId {
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::GetVersion),
            0x03 => Some(Self::Reboot),
            0x10 => Some(Self::LoraTx),
            0x11 => Some(Self::SetSpreadingFactor),
            0x12 => Some(Self::GetRadioConfig),
            0x20 => Some(Self::GetBoxStatus),
            _ => None,
        }
    }
}

/// Response IDs (device -> host).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseId {
    Version = 0x01,
    TxComplete = 0x10,
    RxPacket = 0x11,
    RadioConfig = 0x12,
    TxRefused = 0x13,
    BoxStatus = 0x20,
    Error = 0xFF,
}

impl ResponseId {
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Version),
            0x10 => Some(Self::TxComplete),
            0x11 => Some(Self::RxPacket),
            0x12 => Some(Self::RadioConfig),
            0x13 => Some(Self::TxRefused),
            0x20 => Some(Self::BoxStatus),
            0xFF => Some(Self::Error),
            _ => None,
        }
    }
}

/// A command parsed from (or to be sent over) the wire.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)] // Boxing not available in no_std
pub enum Command {
    GetVersion,
    Reboot,
    LoraTx { data: Vec<u8, MAX_LORA_PAYLOAD> },
    SetSpreadingFactor { spreading_factor: u8 },
    GetRadioConfig,
    GetBoxStatus,
}

impl Command {
    /// The command id for this command.
    pub fn id(&self) -> CommandId {
        match self {
            Command::GetVersion => CommandId::GetVersion,
            Command::Reboot => CommandId::Reboot,
            Command::LoraTx { .. } => CommandId::LoraTx,
            Command::SetSpreadingFactor { .. } => CommandId::SetSpreadingFactor,
            Command::GetRadioConfig => CommandId::GetRadioConfig,
            Command::GetBoxStatus => CommandId::GetBoxStatus,
        }
    }

    /// Build a `LoraTx` command from a byte slice. Errors if `data` exceeds
    /// [`MAX_LORA_PAYLOAD`].
    pub fn lora_tx(data: &[u8]) -> Result<Self, CapacityError> {
        let mut buf = Vec::new();
        buf.extend_from_slice(data).map_err(|_| CapacityError)?;
        Ok(Command::LoraTx { data: buf })
    }
}

/// Status codes used in [`Response::Error`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseStatus {
    Success = 0x00,
    InvalidCommand = 0x01,
    InvalidLength = 0x02,
    CrcError = 0x03,
    InvalidVersion = 0x04,
    /// A parameter value is out of range (e.g. spreading factor outside 7-12).
    InvalidParameter = 0x05,
    LoraError = 0x10,
    Timeout = 0x11,
}

impl ResponseStatus {
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::Success),
            0x01 => Some(Self::InvalidCommand),
            0x02 => Some(Self::InvalidLength),
            0x03 => Some(Self::CrcError),
            0x04 => Some(Self::InvalidVersion),
            0x05 => Some(Self::InvalidParameter),
            0x10 => Some(Self::LoraError),
            0x11 => Some(Self::Timeout),
            _ => None,
        }
    }
}

/// A response parsed from (or to be sent over) the wire.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)] // Boxing not available in no_std
pub enum Response {
    /// Firmware version.
    Version { major: u8, minor: u8, patch: u8 },
    /// LoRa transmit completed.
    TxComplete,
    /// Received LoRa packet (unsolicited), with signal stats.
    RxPacket {
        data: Vec<u8, MAX_LORA_PAYLOAD>,
        rssi: i16,
        snr: i8,
    },
    /// The active radio configuration (reply to SetSpreadingFactor and
    /// GetRadioConfig).
    RadioConfig {
        frequency_hz: u32,
        spreading_factor: u8,
        bandwidth_khz: u32,
        coding_rate: u8,
        tx_power_dbm: i8,
    },
    /// LoraTx refused: transmitting now would exceed the regulatory duty
    /// cycle budget. Retry once `retry_after_secs` have passed; `u32::MAX`
    /// means the packet exceeds the entire hourly budget and can never be
    /// sent with the current radio settings.
    TxRefused { retry_after_secs: u32 },
    /// A World Box's status (reply to GetBoxStatus).
    BoxStatus(BoxStatus),
    /// Error with a status code and the originating command id.
    Error {
        status: ResponseStatus,
        original_command_id: u8,
    },
}

impl Response {
    pub fn error(status: ResponseStatus, command_id: CommandId) -> Self {
        Self::Error {
            status,
            original_command_id: command_id as u8,
        }
    }

    pub fn error_raw(status: ResponseStatus, original_command_id: u8) -> Self {
        Self::Error {
            status,
            original_command_id,
        }
    }

    /// Build an `RxPacket` response from a byte slice. Errors if `data` exceeds
    /// [`MAX_LORA_PAYLOAD`].
    pub fn rx_packet(data: &[u8], rssi: i16, snr: i8) -> Result<Self, CapacityError> {
        let mut buf = Vec::new();
        buf.extend_from_slice(data).map_err(|_| CapacityError)?;
        Ok(Response::RxPacket {
            data: buf,
            rssi,
            snr,
        })
    }
}

/// Longest WiFi network name or hostname carried in [`BoxStatus`].
pub const MAX_BOX_NAME: usize = 32;

/// How the box's WiFi is protected, so the phone asks for exactly that network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WifiSecurity {
    /// Sent by boxes from before this was reported.
    #[default]
    Unknown,
    Open,
    Wpa2,
    Wpa3,
}

/// What a World Box offers, so the app shows only what it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BoxFeatures {
    pub maps: bool,
    pub routing: bool,
    /// Place search on the map
    pub search: bool,
    pub wiki: bool,
    /// Walkie Textie relays messages over LoRa
    pub messaging: bool,
}

/// What a World Box reports about itself, so the app can show it and find the
/// box's WiFi for the map. The WiFi password is never sent: Bluetooth here is
/// not encrypted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BoxStatus {
    pub gps_fix: bool,
    /// Latitude and longitude in units of 1e-7 degrees, when there is a fix.
    pub position_e7: Option<(i32, i32)>,
    pub satellites: Option<u8>,
    pub battery_percent: Option<u8>,
    /// The SD card's datasets opened.
    pub card_ok: bool,
    /// The WiFi access point is up.
    pub wifi_on: bool,
    pub wifi_clients: u8,
    pub wifi_ssid: heapless::String<MAX_BOX_NAME>,
    /// Where the map is served, such as `world.local`.
    pub hostname: heapless::String<MAX_BOX_NAME>,
    pub wifi_security: WifiSecurity,
    /// The access point's MAC address, so the phone can join that exact radio.
    pub wifi_bssid: Option<[u8; 6]>,
    /// `None` from boxes made before features were reported.
    pub features: Option<BoxFeatures>,
}

/// A payload exceeded [`MAX_LORA_PAYLOAD`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityError;
