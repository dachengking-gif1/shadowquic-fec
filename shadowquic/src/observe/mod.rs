#[cfg(feature = "statistics")]
mod imple;
#[cfg(not(feature = "statistics"))]
mod unimpl;

pub mod fec;

#[cfg(feature = "statistics")]
pub use self::imple::*;
#[cfg(not(feature = "statistics"))]
pub use self::unimpl::*;

#[cfg(all(test, feature = "statistics"))]
mod inbound_tests;
