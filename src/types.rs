use crate::errors::XylemError;
use jiff::civil::DateTime;
use jiff::tz::Offset;
use jiff::Timestamp;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

// Hive datetime format: YYYY-MM-DDTHH:MM:SS (always UTC)
const HIVE_TIME_FORMAT: &str = "%Y-%m-%dT%H:%M:%S";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HiveTime(Timestamp);

impl HiveTime {
    /// Construct a `HiveTime` from Unix timestamp seconds (UTC).
    pub fn from_unix_timestamp(secs: i64) -> Result<Self, XylemError> {
        let ts = Timestamp::from_second(secs).map_err(|e| {
            XylemError::SerializationError(format!("invalid unix timestamp {}: {}", secs, e))
        })?;
        Ok(HiveTime(ts))
    }

    /// Return the Unix timestamp in whole seconds (UTC).
    pub fn unix_timestamp(&self) -> i64 {
        self.0.as_second()
    }

    /// Return the current UTC time truncated to whole seconds.
    pub fn now_utc() -> Self {
        let secs = Timestamp::now().as_second();
        HiveTime(Timestamp::from_second(secs).expect("system clock within valid timestamp range"))
    }

    /// Parse a Hive UTC timestamp string (`YYYY-MM-DDTHH:MM:SS`).
    pub fn parse(s: &str) -> Result<Self, XylemError> {
        let dt = DateTime::strptime(HIVE_TIME_FORMAT, s).map_err(|e| {
            XylemError::SerializationError(format!("invalid HiveTime '{}': {}", s, e))
        })?;
        let ts = Offset::UTC.to_timestamp(dt).map_err(|e| {
            XylemError::SerializationError(format!("HiveTime out of range '{}': {}", s, e))
        })?;
        Ok(HiveTime(ts))
    }

    /// Return a new `HiveTime` shifted by `secs` seconds (positive or negative).
    pub fn add_seconds(&self, secs: i64) -> Result<Self, XylemError> {
        let new_secs = self.0.as_second().checked_add(secs).ok_or_else(|| {
            XylemError::SerializationError("HiveTime timestamp overflow".to_string())
        })?;
        Self::from_unix_timestamp(new_secs)
    }
}

impl fmt::Display for HiveTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dt = Offset::UTC.to_datetime(self.0);
        write!(f, "{}", dt.strftime(HIVE_TIME_FORMAT))
    }
}

impl FromStr for HiveTime {
    type Err = XylemError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for HiveTime {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for HiveTime {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        HiveTime::parse(&s).map_err(de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetAmount {
    /// Integer amount in smallest base units (satoshis / micro-VESTS).
    pub amount: i64,
    /// Decimal precision (3 for HIVE/HBD, 6 for VESTS).
    pub precision: u8,
    /// Asset symbol (e.g. "HIVE", "HBD", "VESTS").
    pub symbol: String,
}

impl AssetAmount {
    fn expected_precision(symbol: &str) -> Result<u8, XylemError> {
        match symbol {
            "HIVE" | "STEEM" | "HBD" | "SBD" => Ok(3),
            "VESTS" => Ok(6),
            _ => Err(XylemError::SerializationError(format!(
                "unknown asset symbol: {}",
                symbol
            ))),
        }
    }

    pub fn parse(s: &str) -> Result<Self, XylemError> {
        let parts: Vec<&str> = s.split_whitespace().collect();
        if parts.len() != 2 {
            return Err(XylemError::SerializationError(format!(
                "invalid asset amount format: {}",
                s
            )));
        }

        let symbol = parts[1];
        let precision = Self::expected_precision(symbol)?;
        let num_str = parts[0];

        let (negative, unsigned_str) = match num_str.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, num_str),
        };

        let mut split = unsigned_str.split('.');
        let whole_str = split.next().unwrap_or("");
        let frac_str = split.next().unwrap_or("");
        if split.next().is_some()
            || whole_str.is_empty()
            || !whole_str.bytes().all(|b| b.is_ascii_digit())
            || !frac_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(XylemError::SerializationError(format!(
                "invalid asset numeric value: {}",
                num_str
            )));
        }

        if frac_str.len() > precision as usize {
            return Err(XylemError::SerializationError(format!(
                "too many decimal places for {} (max {}): {}",
                symbol, precision, num_str
            )));
        }

        let scale = 10u128.pow(precision as u32);
        let whole = whole_str.parse::<u128>().map_err(|e| {
            XylemError::SerializationError(format!("invalid asset integer part: {}", e))
        })?;
        let frac = if frac_str.is_empty() {
            0u128
        } else {
            let frac_raw = frac_str.parse::<u128>().map_err(|e| {
                XylemError::SerializationError(format!("invalid asset fractional part: {}", e))
            })?;
            let pad = 10u128.pow(precision as u32 - frac_str.len() as u32);
            frac_raw * pad
        };

        let total = whole
            .checked_mul(scale)
            .and_then(|v| v.checked_add(frac))
            .ok_or_else(|| {
                XylemError::SerializationError(format!("asset amount overflow: {}", s))
            })?;

        let amount = if negative {
            if total == (i64::MAX as u128) + 1 {
                i64::MIN
            } else if total <= i64::MAX as u128 {
                -(total as i64)
            } else {
                return Err(XylemError::SerializationError(format!(
                    "asset amount underflow: {}",
                    s
                )));
            }
        } else {
            i64::try_from(total).map_err(|_| {
                XylemError::SerializationError(format!("asset amount overflow: {}", s))
            })?
        };

        Ok(AssetAmount {
            amount,
            precision,
            symbol: symbol.to_string(),
        })
    }

    /// Convert to an approximate `f64` value (lossy above 2^53 base units).
    pub fn to_f64(&self) -> f64 {
        self.amount as f64 / 10f64.powi(self.precision as i32)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, XylemError> {
        let expected = Self::expected_precision(&self.symbol)?;
        if self.precision != expected {
            return Err(XylemError::SerializationError(format!(
                "invalid precision {} for {} (expected {})",
                self.precision, self.symbol, expected
            )));
        }

        // legacy wire symbols for signing
        let wire_symbol = match self.symbol.as_str() {
            "HIVE" => "STEEM",
            "HBD" => "SBD",
            other => other,
        };

        if wire_symbol.len() > 7 {
            return Err(XylemError::SerializationError(
                "asset symbol cannot exceed 7 characters".to_string(),
            ));
        }

        let mut buf = Vec::with_capacity(16);
        // Write satoshis as little-endian i64
        buf.extend_from_slice(&self.amount.to_le_bytes());
        // Write precision as u8
        buf.push(self.precision);

        // Write symbol padded to 7 bytes
        let symbol_bytes = wire_symbol.as_bytes();
        buf.extend_from_slice(symbol_bytes);
        buf.extend(std::iter::repeat_n(0, 7 - symbol_bytes.len()));

        Ok(buf)
    }

    pub fn from_bytes(bytes: &[u8], pos: &mut usize) -> Result<Self, XylemError> {
        if *pos + 16 > bytes.len() {
            return Err(XylemError::SerializationError(
                "unexpected end reading asset amount".to_string(),
            ));
        }
        let amount = i64::from_le_bytes([
            bytes[*pos],
            bytes[*pos + 1],
            bytes[*pos + 2],
            bytes[*pos + 3],
            bytes[*pos + 4],
            bytes[*pos + 5],
            bytes[*pos + 6],
            bytes[*pos + 7],
        ]);
        *pos += 8;
        let precision = bytes[*pos];
        *pos += 1;
        let symbol_bytes = &bytes[*pos..*pos + 7];
        *pos += 7;
        let (display_symbol, expected_precision) = match symbol_bytes {
            b"STEEM\0\0" => ("HIVE", 3u8),
            b"SBD\0\0\0\0" => ("HBD", 3u8),
            b"VESTS\0\0" => ("VESTS", 6u8),
            _ => {
                return Err(XylemError::SerializationError(format!(
                    "invalid wire asset symbol bytes: {:02x?}",
                    symbol_bytes
                )));
            }
        };
        if precision != expected_precision {
            return Err(XylemError::SerializationError(format!(
                "invalid asset precision {} for {} (expected {})",
                precision, display_symbol, expected_precision
            )));
        }
        Ok(AssetAmount {
            amount,
            precision,
            symbol: display_symbol.to_string(),
        })
    }
}

impl fmt::Display for AssetAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.amount < 0 { "-" } else { "" };
        let abs = self.amount.unsigned_abs();
        if self.precision == 0 {
            return write!(f, "{}{} {}", sign, abs, self.symbol);
        }
        let scale = 10u128.pow(self.precision as u32);
        let whole = (abs as u128) / scale;
        let frac = (abs as u128) % scale;
        write!(
            f,
            "{}{}.{:0width$} {}",
            sign,
            whole,
            frac,
            self.symbol,
            width = self.precision as usize
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicGlobalProperties {
    pub head_block_number: u32,
    pub head_block_id: String,
    pub time: HiveTime,
    pub last_irreversible_block_num: u32,
    pub total_vesting_fund_hive: String,
    pub total_vesting_shares: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manabar {
    #[serde(deserialize_with = "deserialize_mana_val")]
    pub current_mana: f64,
    pub last_update_time: i64,
}

// Deserialize current_mana supporting both string and numeric types robustly
fn deserialize_mana_val<'de, D>(deserializer: D) -> Result<f64, D::Error>
where
    D: Deserializer<'de>,
{
    let value: serde_json::Value = Deserialize::deserialize(deserializer)?;
    match value {
        serde_json::Value::Number(num) => num
            .as_f64()
            .ok_or_else(|| de::Error::custom("invalid float number")),
        serde_json::Value::String(s) => s.parse::<f64>().map_err(de::Error::custom),
        _ => Err(de::Error::custom("unexpected mana value type")),
    }
}

// Deserialize u64 supporting both JSON integers and stringified integers (e.g. to_withdraw/withdrawn on Hive mainnet)
fn deserialize_u64_or_string<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    let value: serde_json::Value = Deserialize::deserialize(deserializer)?;
    match value {
        serde_json::Value::Number(num) => num
            .as_u64()
            .ok_or_else(|| de::Error::custom("invalid u64 number")),
        serde_json::Value::String(s) => s.parse::<u64>().map_err(de::Error::custom),
        _ => Err(de::Error::custom("expected u64 or string")),
    }
}

// Deserialize virtual_op supporting both bool (mock/legacy) and integer (HF26+ hived)
fn deserialize_bool_or_int<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let value: serde_json::Value = Deserialize::deserialize(deserializer)?;
    match value {
        serde_json::Value::Bool(b) => Ok(b),
        serde_json::Value::Number(num) => num
            .as_u64()
            .map(|n| n != 0)
            .ok_or_else(|| de::Error::custom("invalid integer for bool")),
        _ => Err(de::Error::custom("expected bool or integer")),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountData {
    pub name: String,
    pub voting_power: f64,
    pub voting_manabar: Manabar,
    pub last_vote_time: HiveTime,
    pub balance: String,
    pub hbd_balance: String,
    pub vesting_shares: String,
    pub created: HiveTime,
    pub owner: Authority,
    pub active: Authority,
    pub posting: Authority,
    pub memo_key: String,
    #[serde(default)]
    pub recovery_account: String,
    #[serde(default)]
    pub savings_balance: String,
    #[serde(default)]
    pub savings_hbd_balance: String,
    #[serde(default)]
    pub savings_withdraw_requests: u8,
    #[serde(default, deserialize_with = "deserialize_u64_or_string")]
    pub to_withdraw: u64,
    #[serde(default, deserialize_with = "deserialize_u64_or_string")]
    pub withdrawn: u64,
    #[serde(default)]
    pub vesting_withdraw_rate: String,
    #[serde(default)]
    pub next_vesting_withdrawal: Option<HiveTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockHeader {
    pub previous: String,
    pub timestamp: HiveTime,
    pub witness: String,
    pub transaction_merkle_root: String,
}

use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct Authority {
    pub weight_threshold: u32,
    pub account_auths: HashMap<String, u16>,
    pub key_auths: HashMap<String, u16>,
}

impl Serialize for Authority {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct WireAuthority<'a> {
            weight_threshold: u32,
            account_auths: Vec<(&'a String, &'a u16)>,
            key_auths: Vec<(&'a String, &'a u16)>,
        }

        let mut account_auths: Vec<(&String, &u16)> = self.account_auths.iter().collect();
        account_auths.sort_by(|a, b| a.0.cmp(b.0));

        let mut key_auths: Vec<(&String, &u16)> = self.key_auths.iter().collect();
        key_auths.sort_by(|a, b| a.0.cmp(b.0));

        let wire = WireAuthority {
            weight_threshold: self.weight_threshold,
            account_auths,
            key_auths,
        };

        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Authority {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawAuthority {
            weight_threshold: u32,
            account_auths: serde_json::Value,
            key_auths: serde_json::Value,
        }

        let raw = RawAuthority::deserialize(deserializer)?;

        let account_auths = parse_auths(raw.account_auths).map_err(de::Error::custom)?;
        let key_auths = parse_auths(raw.key_auths).map_err(de::Error::custom)?;

        Ok(Authority {
            weight_threshold: raw.weight_threshold,
            account_auths,
            key_auths,
        })
    }
}

fn parse_auths(val: serde_json::Value) -> Result<HashMap<String, u16>, String> {
    match val {
        serde_json::Value::Object(map) => {
            let mut res = HashMap::new();
            for (k, v) in map {
                let weight = v
                    .as_u64()
                    .ok_or_else(|| "invalid weight: not a number".to_string())?
                    as u16;
                res.insert(k, weight);
            }
            Ok(res)
        }
        serde_json::Value::Array(arr) => {
            let mut res = HashMap::new();
            for item in arr {
                let pair = item
                    .as_array()
                    .ok_or_else(|| "expected array of pairs".to_string())?;
                if pair.len() != 2 {
                    return Err("expected pair of [name/key, weight]".to_string());
                }
                let k = pair[0]
                    .as_str()
                    .ok_or_else(|| "key is not a string".to_string())?
                    .to_string();
                let weight = pair[1]
                    .as_u64()
                    .ok_or_else(|| "weight is not a number".to_string())?
                    as u16;
                res.insert(k, weight);
            }
            Ok(res)
        }
        _ => Err("expected object or array for authority auths".to_string()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RCInfo {
    pub last_mana: i64,
    pub current_mana: i64,
    pub max_mana: i64,
    pub last_update_time: i64,
    pub last_percent: f64,
    pub current_percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Price {
    pub base: String,
    pub quote: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainProperties {
    pub account_creation_fee: String,
    pub maximum_block_size: u32,
    pub hbd_interest_rate: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VestingDelegation {
    pub id: u64,
    pub delegator: String,
    pub delegatee: String,
    pub vesting_shares: String,
    pub min_delegation_time: HiveTime,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WithdrawRoute {
    #[serde(default)]
    pub id: u64,
    pub from_account: String,
    pub to_account: String,
    pub percent: u16,
    pub auto_vest: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavingsWithdraw {
    #[serde(default)]
    pub id: u64,
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub memo: String,
    pub request_id: u32,
    pub amount: String,
    pub complete: HiveTime,
}

#[derive(Debug, Clone, Serialize)]
pub struct OperationTuple(pub String, pub serde_json::Value);

impl OperationTuple {
    /// Extracts a typed transfer operation, returning `Ok(None)` for unrelated operations.
    pub fn transfer(&self) -> Result<Option<crate::operations::Transfer>, XylemError> {
        let Some(data) = self.matching_object("transfer")? else {
            return Ok(None);
        };

        let from = required_string(data, "from")?;
        let to = required_string(data, "to")?;
        let amount = required_string(data, "amount")?;
        AssetAmount::parse(&amount).map_err(|err| XylemError::MalformedAmount(err.to_string()))?;
        let memo = match data.get("memo") {
            None => String::new(),
            Some(value) => value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| XylemError::WrongOperationFieldType("memo".to_string()))?,
        };

        Ok(Some(crate::operations::Transfer {
            from,
            to,
            amount,
            memo,
        }))
    }

    /// Extracts a typed custom JSON operation, returning `Ok(None)` for unrelated operations.
    pub fn custom_json(&self) -> Result<Option<crate::operations::CustomJson>, XylemError> {
        let Some(data) = self.matching_object("custom_json")? else {
            return Ok(None);
        };

        Ok(Some(crate::operations::CustomJson {
            id: required_string(data, "id")?,
            json: required_string(data, "json")?,
            required_auths: required_string_array(data, "required_auths")?,
            required_posting_auths: required_string_array(data, "required_posting_auths")?,
        }))
    }

    pub fn custom_json_id(&self) -> Option<String> {
        if self.0 == "custom_json" {
            self.1
                .get("id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        } else {
            None
        }
    }

    fn matching_object(
        &self,
        operation_type: &str,
    ) -> Result<Option<&serde_json::Map<String, serde_json::Value>>, XylemError> {
        if self.0 != operation_type {
            return Ok(None);
        }
        self.1.as_object().map(Some).ok_or_else(|| {
            XylemError::MalformedOperationTuple("operation value is not an object".to_string())
        })
    }
}

fn required_string(
    data: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<String, XylemError> {
    let value = data
        .get(field)
        .ok_or_else(|| XylemError::MissingOperationField(field.to_string()))?;
    let value = value
        .as_str()
        .ok_or_else(|| XylemError::WrongOperationFieldType(field.to_string()))?;
    if value.is_empty() {
        return Err(XylemError::MissingOperationField(field.to_string()));
    }
    Ok(value.to_string())
}

fn required_string_array(
    data: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Vec<String>, XylemError> {
    let value = data
        .get(field)
        .ok_or_else(|| XylemError::MissingOperationField(field.to_string()))?;
    let values = value
        .as_array()
        .ok_or_else(|| XylemError::MalformedAuthorizationArray(field.to_string()))?;
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            value.as_str().map(str::to_owned).ok_or_else(|| {
                XylemError::MalformedAuthorizationArray(format!("{}[{}]", field, index))
            })
        })
        .collect()
}

impl<'de> Deserialize<'de> for OperationTuple {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let val = serde_json::Value::deserialize(deserializer)?;
        if let Some(arr) = val.as_array() {
            if arr.len() == 2 {
                let name = arr[0]
                    .as_str()
                    .ok_or_else(|| de::Error::custom("operation name is not a string"))?
                    .to_string();
                let body = arr[1].clone();
                return Ok(OperationTuple(name, body));
            }
            return Err(de::Error::custom("invalid operation tuple array size"));
        } else if let Some(obj) = val.as_object() {
            let name = obj
                .get("type")
                .and_then(|t| t.as_str())
                .ok_or_else(|| de::Error::custom("operation object missing string field 'type'"))?
                .to_string();
            let body = obj.get("value").cloned().unwrap_or(serde_json::Value::Null);
            return Ok(OperationTuple(name, body));
        }
        Err(de::Error::custom("invalid operation tuple format"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionInBlock {
    pub ref_block_num: u16,
    pub ref_block_prefix: u32,
    pub expiration: HiveTime,
    pub operations: Vec<OperationTuple>,
    pub extensions: Vec<serde_json::Value>,
    pub signatures: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Block {
    pub block_id: String,
    pub previous: String,
    pub timestamp: HiveTime,
    pub witness: String,
    pub transaction_merkle_root: String,
    pub extensions: Vec<serde_json::Value>,
    pub witness_signature: String,
    pub transactions: Vec<TransactionInBlock>,
    pub transaction_ids: Vec<String>,
    pub signing_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppliedOperation {
    pub trx_id: String,
    pub block: u32,
    pub trx_in_block: u32,
    pub op_in_trx: u32,
    #[serde(deserialize_with = "deserialize_bool_or_int")]
    pub virtual_op: bool,
    pub op: OperationTuple,
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryItem {
    pub seq: u64,
    pub op: AppliedOperation,
}

impl<'de> Deserialize<'de> for HistoryItem {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let arr = Vec::<serde_json::Value>::deserialize(deserializer)?;
        if arr.len() != 2 {
            return Err(de::Error::custom(
                "invalid history item format: expected 2 elements",
            ));
        }
        let seq = arr[0]
            .as_u64()
            .ok_or_else(|| de::Error::custom("history item sequence is not a u64"))?;
        let op: AppliedOperation =
            serde_json::from_value(arr[1].clone()).map_err(de::Error::custom)?;
        Ok(HistoryItem { seq, op })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamingMode {
    #[serde(rename = "latest")]
    Latest,
    #[serde(rename = "irreversible")]
    Irreversible,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_operation_tuple_custom_json_id() {
        let json_data = json!(["custom_json", {"id": "hiveidentity", "json": "{}", "required_posting_auths": ["alice"]}]);
        let ot: OperationTuple = serde_json::from_value(json_data).unwrap();
        assert_eq!(ot.custom_json_id(), Some("hiveidentity".to_string()));

        let json_data_other =
            json!(["transfer", {"from": "alice", "to": "bob", "amount": "1.000 HIVE"}]);
        let ot_other: OperationTuple = serde_json::from_value(json_data_other).unwrap();
        assert_eq!(ot_other.custom_json_id(), None);

        let json_data_missing = json!(["custom_json", {"json": "{}"}]);
        let ot_missing: OperationTuple = serde_json::from_value(json_data_missing).unwrap();
        assert_eq!(ot_missing.custom_json_id(), None);
    }

    #[test]
    fn test_operation_tuple_transfer_helpers() {
        for value in [
            json!(["transfer", {"from": "alice", "to": "bob", "amount": "1.000 HIVE", "memo": "hi"}]),
            json!({"type": "transfer", "value": {"from": "alice", "to": "bob", "amount": "2.500 HBD"}}),
        ] {
            let operation: OperationTuple = serde_json::from_value(value).unwrap();
            let transfer = operation.transfer().unwrap().unwrap();
            assert_eq!(transfer.from, "alice");
            assert_eq!(transfer.to, "bob");
            assert!(transfer.amount == "1.000 HIVE" || transfer.amount == "2.500 HBD");
            assert!(transfer.memo == "hi" || transfer.memo.is_empty());
        }

        let unrelated: OperationTuple = serde_json::from_value(json!([
            "vote",
            {"voter": "alice"}
        ]))
        .unwrap();
        assert!(unrelated.transfer().unwrap().is_none());

        for field in ["from", "to", "amount"] {
            let mut data = json!({"from": "alice", "to": "bob", "amount": "1.000 HIVE"});
            data.as_object_mut().unwrap().remove(field);
            let operation = OperationTuple("transfer".to_string(), data);
            assert!(matches!(
                operation.transfer(),
                Err(XylemError::MissingOperationField(ref name)) if name == field
            ));
        }

        let wrong_type = OperationTuple(
            "transfer".to_string(),
            json!({"from": "alice", "to": "bob", "amount": 1.0}),
        );
        assert!(matches!(
            wrong_type.transfer(),
            Err(XylemError::WrongOperationFieldType(ref name)) if name == "amount"
        ));

        let malformed_amount = OperationTuple(
            "transfer".to_string(),
            json!({"from": "alice", "to": "bob", "amount": "not-an-amount"}),
        );
        assert!(matches!(
            malformed_amount.transfer(),
            Err(XylemError::MalformedAmount(_))
        ));
    }

    #[test]
    fn test_operation_tuple_custom_json_helper() {
        for value in [
            json!(["custom_json", {"id": "x/hiveidentity", "required_auths": ["alice"], "required_posting_auths": [], "json": "{\"ok\":true}"}]),
            json!({"type": "custom_json", "value": {"id": "x/hivebridge", "required_auths": [], "required_posting_auths": ["bob"], "json": "payload"}}),
        ] {
            let operation: OperationTuple = serde_json::from_value(value).unwrap();
            let custom_json = operation.custom_json().unwrap().unwrap();
            assert!(!custom_json.id.is_empty());
            assert!(!custom_json.json.is_empty());
            assert!(
                custom_json.required_auths.is_empty()
                    || custom_json.required_auths == vec!["alice".to_string()]
            );
            assert!(
                custom_json.required_posting_auths.is_empty()
                    || custom_json.required_posting_auths == vec!["bob".to_string()]
            );
        }

        let missing_id = OperationTuple(
            "custom_json".to_string(),
            json!({"json": "{}", "required_auths": [], "required_posting_auths": []}),
        );
        assert!(matches!(
            missing_id.custom_json(),
            Err(XylemError::MissingOperationField(ref name)) if name == "id"
        ));

        let malformed_auths = OperationTuple(
            "custom_json".to_string(),
            json!({"id": "id", "json": "{}", "required_auths": ["alice", 1], "required_posting_auths": []}),
        );
        assert!(matches!(
            malformed_auths.custom_json(),
            Err(XylemError::MalformedAuthorizationArray(ref name)) if name == "required_auths[1]"
        ));

        let unrelated: OperationTuple = serde_json::from_value(json!([
            "transfer",
            {"from": "alice", "to": "bob", "amount": "1.000 HIVE"}
        ]))
        .unwrap();
        assert!(unrelated.custom_json().unwrap().is_none());
    }

    #[test]
    fn test_authority_json() {
        // Deserialization from wire format
        let json_data = json!({
            "weight_threshold": 2,
            "account_auths": [["bob", 1]],
            "key_auths": [["STM5key1111111111111111111111111111111111111111111111", 2]]
        });
        let auth: Authority = serde_json::from_value(json_data).unwrap();
        assert_eq!(auth.weight_threshold, 2);
        assert_eq!(auth.account_auths.get("bob"), Some(&1));
        assert_eq!(
            auth.key_auths
                .get("STM5key1111111111111111111111111111111111111111111111"),
            Some(&2)
        );

        // Serialization
        let mut account_auths = HashMap::new();
        account_auths.insert("carol".to_string(), 2);
        account_auths.insert("bob".to_string(), 1);
        let mut key_auths = HashMap::new();
        key_auths.insert("STM5keyone".to_string(), 1);

        let auth_orig = Authority {
            weight_threshold: 3,
            account_auths,
            key_auths,
        };

        let serialized = serde_json::to_value(&auth_orig).unwrap();
        let expected = json!({
            "weight_threshold": 3,
            "account_auths": [["bob", 1], ["carol", 2]],
            "key_auths": [["STM5keyone", 1]]
        });
        assert_eq!(serialized, expected);
    }

    #[test]
    fn test_account_data_deserialization() {
        let json_data = json!({
            "name": "alice",
            "voting_power": 10000.0,
            "voting_manabar": {
                "current_mana": 1000000.0,
                "last_update_time": 1718888888
            },
            "last_vote_time": "2026-06-09T12:00:00",
            "balance": "100.000 HIVE",
            "hbd_balance": "50.000 HBD",
            "vesting_shares": "1000000.000000 VESTS",
            "created": "2026-06-09T12:00:00",
            "owner": {
                "weight_threshold": 1,
                "account_auths": [],
                "key_auths": [["STM5ownerkey1111111111111111111111111111111111111111", 1]]
            },
            "active": {
                "weight_threshold": 2,
                "account_auths": [["bob", 1]],
                "key_auths": [["STM5activekey111111111111111111111111111111111111111", 2]]
            },
            "posting": {
                "weight_threshold": 1,
                "account_auths": [],
                "key_auths": [["STM5postingkey11111111111111111111111111111111111111", 1]]
            },
            "memo_key": "STM5memokey1111111111111111111111111111111111111111111"
        });

        let acc: AccountData = serde_json::from_value(json_data).unwrap();
        assert_eq!(acc.name, "alice");
        assert_eq!(
            acc.memo_key,
            "STM5memokey1111111111111111111111111111111111111111111"
        );
        assert_eq!(acc.owner.weight_threshold, 1);
        assert_eq!(
            acc.owner
                .key_auths
                .get("STM5ownerkey1111111111111111111111111111111111111111"),
            Some(&1)
        );
        assert_eq!(acc.active.weight_threshold, 2);
        assert_eq!(acc.active.account_auths.get("bob"), Some(&1));
        assert_eq!(acc.posting.weight_threshold, 1);
        // Defaults when omitted (minimal mock RPC)
        assert_eq!(acc.recovery_account, "");
        assert_eq!(acc.savings_balance, "");
        assert_eq!(acc.savings_hbd_balance, "");
        assert_eq!(acc.savings_withdraw_requests, 0);
        assert_eq!(acc.to_withdraw, 0);
        assert_eq!(acc.withdrawn, 0);
        assert_eq!(acc.vesting_withdraw_rate, "");
        assert_eq!(acc.next_vesting_withdrawal, None);
    }

    #[test]
    fn test_account_data_custody_fields_mainnet_and_numeric() {
        // Real Hive mainnet format: stringified large u64 for to_withdraw/withdrawn
        let mainnet_json = json!({
            "name": "coldvault",
            "voting_power": 10000.0,
            "voting_manabar": {
                "current_mana": "1000000",
                "last_update_time": 1718888888
            },
            "last_vote_time": "2026-06-09T12:00:00",
            "balance": "10.000 HIVE",
            "hbd_balance": "5.000 HBD",
            "vesting_shares": "500000.000000 VESTS",
            "created": "2024-01-01T00:00:00",
            "owner": {"weight_threshold": 1, "account_auths": [], "key_auths": []},
            "active": {"weight_threshold": 1, "account_auths": [], "key_auths": []},
            "posting": {"weight_threshold": 1, "account_auths": [], "key_auths": []},
            "memo_key": "STM5memokey",
            "recovery_account": "cambium-recovery",
            "savings_balance": "0.000 HIVE",
            "savings_hbd_balance": "100.000 HBD",
            "savings_withdraw_requests": 2,
            "to_withdraw": "123456789000",
            "withdrawn": "9876543210",
            "vesting_withdraw_rate": "9496.676076 VESTS",
            "next_vesting_withdrawal": "2026-06-16T12:00:00"
        });
        let acc: AccountData = serde_json::from_value(mainnet_json).unwrap();
        assert_eq!(acc.recovery_account, "cambium-recovery");
        assert_eq!(acc.savings_balance, "0.000 HIVE");
        assert_eq!(acc.savings_hbd_balance, "100.000 HBD");
        assert_eq!(acc.savings_withdraw_requests, 2);
        assert_eq!(acc.to_withdraw, 123_456_789_000);
        assert_eq!(acc.withdrawn, 9_876_543_210);
        assert_eq!(acc.vesting_withdraw_rate, "9496.676076 VESTS");
        assert!(acc.next_vesting_withdrawal.is_some());

        // Hoverfly / numeric 0 format
        let numeric_json = json!({
            "name": "coldvault",
            "voting_power": 10000.0,
            "voting_manabar": {
                "current_mana": 0,
                "last_update_time": 1718888888
            },
            "last_vote_time": "2026-06-09T12:00:00",
            "balance": "0.000 HIVE",
            "hbd_balance": "0.000 HBD",
            "vesting_shares": "0.000000 VESTS",
            "created": "2024-01-01T00:00:00",
            "owner": {"weight_threshold": 1, "account_auths": [], "key_auths": []},
            "active": {"weight_threshold": 1, "account_auths": [], "key_auths": []},
            "posting": {"weight_threshold": 1, "account_auths": [], "key_auths": []},
            "memo_key": "STM5memokey",
            "recovery_account": "steem",
            "savings_balance": "0.000 HIVE",
            "savings_hbd_balance": "0.000 HBD",
            "savings_withdraw_requests": 0,
            "to_withdraw": 0,
            "withdrawn": 0,
            "vesting_withdraw_rate": "0.000000 VESTS",
            "next_vesting_withdrawal": null
        });
        let acc_num: AccountData = serde_json::from_value(numeric_json).unwrap();
        assert_eq!(acc_num.to_withdraw, 0);
        assert_eq!(acc_num.withdrawn, 0);
        assert_eq!(acc_num.next_vesting_withdrawal, None);
    }

    #[test]
    fn test_applied_operation_virtual_op_bool_and_int() {
        let with_bool = json!({
            "trx_id": "0000000000000000000000000000000000000000",
            "block": 100,
            "trx_in_block": 0,
            "op_in_trx": 1,
            "virtual_op": true,
            "op": ["fill_vesting_withdraw", {"from_account": "coldvault", "to_account": "hotwallet"}]
        });
        let op_bool: AppliedOperation = serde_json::from_value(with_bool).unwrap();
        assert!(op_bool.virtual_op);

        let with_int = json!({
            "trx_id": "0000000000000000000000000000000000000000",
            "block": 100,
            "trx_in_block": 4294967295u32,
            "op_in_trx": 1,
            "virtual_op": 1,
            "op": ["fill_transfer_from_savings", {"from": "coldvault", "to": "hotwallet"}]
        });
        let op_int: AppliedOperation = serde_json::from_value(with_int).unwrap();
        assert!(op_int.virtual_op);

        let with_zero = json!({
            "trx_id": "abc",
            "block": 100,
            "trx_in_block": 0,
            "op_in_trx": 0,
            "virtual_op": 0,
            "op": ["transfer", {"from": "a", "to": "b", "amount": "1.000 HIVE"}]
        });
        let op_zero: AppliedOperation = serde_json::from_value(with_zero).unwrap();
        assert!(!op_zero.virtual_op);
    }

    #[test]
    fn test_hive_time_roundtrip_and_helpers() {
        let t = HiveTime::parse("2026-06-15T12:30:45").unwrap();
        assert_eq!(t.to_string(), "2026-06-15T12:30:45");
        assert_eq!("2026-06-15T12:30:45".parse::<HiveTime>().unwrap(), t);

        let ts = t.unix_timestamp();
        assert_eq!(HiveTime::from_unix_timestamp(ts).unwrap(), t);

        let plus_min = t.add_seconds(60).unwrap();
        assert_eq!(plus_min.to_string(), "2026-06-15T12:31:45");
        assert!(plus_min > t);

        let json_val = serde_json::to_value(t).unwrap();
        assert_eq!(json_val, json!("2026-06-15T12:30:45"));
        let decoded: HiveTime = serde_json::from_value(json_val).unwrap();
        assert_eq!(decoded, t);

        // Hive sentinel timestamp for no active powerdown
        let sentinel = HiveTime::parse("1969-12-31T23:59:59").unwrap();
        assert_eq!(sentinel.unix_timestamp(), -1);
        assert_eq!(sentinel.to_string(), "1969-12-31T23:59:59");

        let now = HiveTime::now_utc();
        assert!(now.unix_timestamp() > 1_700_000_000);
    }

    #[test]
    fn test_asset_amount_high_precision_above_f64_mantissa() {
        // 2^53 + 1 micro-VESTS: f64 would round 9007199254740993 to 9007199254740992
        let exact = AssetAmount::parse("9007199254.740993 VESTS").unwrap();
        assert_eq!(exact.amount, 9_007_199_254_740_993);
        assert_eq!(exact.precision, 6);
        assert_eq!(exact.to_string(), "9007199254.740993 VESTS");

        let bytes = exact.to_bytes().unwrap();
        let mut pos = 0;
        let decoded = AssetAmount::from_bytes(&bytes, &mut pos).unwrap();
        assert_eq!(decoded, exact);
        assert_eq!(decoded.to_string(), "9007199254.740993 VESTS");

        // i64::MAX exact roundtrip
        let max = AssetAmount::parse("9223372036854.775807 VESTS").unwrap();
        assert_eq!(max.amount, i64::MAX);
        assert_eq!(max.to_string(), "9223372036854.775807 VESTS");

        // Negative asset
        let neg = AssetAmount::parse("-0.050 HIVE").unwrap();
        assert_eq!(neg.amount, -50);
        assert_eq!(neg.to_string(), "-0.050 HIVE");

        // Reject excess decimal places instead of silently rounding
        assert!(AssetAmount::parse("1.0001 HIVE").is_err());
        // Reject overflow above i64::MAX
        assert!(AssetAmount::parse("9223372036854.775808 VESTS").is_err());
    }
}
