//! Wireless calculators: Wi-Fi channel plans, RF link budget, 802.11 data
//! rates and airtime, and 802.11 / EAP / TLS code lookup. Offline arithmetic
//! and tables; nothing here touches a radio.

pub mod channels;
pub mod codes;
pub mod commands;
pub mod link;
pub mod rates;
