pub mod artifact;
pub mod catalog;
pub mod dispatch;
pub mod domain;
pub mod error;
pub mod exec;
pub mod harvest;
pub mod model;
pub mod normalize;
pub mod parser;
pub mod post;
pub mod runner;
pub mod store;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
