pub mod web;

#[cfg(feature = "tls")]
pub mod tls;

#[cfg(feature = "tls")]
pub use tls::tls_server_config;

pub use masterpassword_rs::generate_password;
pub use web::api_generate;
pub use web::index;
pub use web::json_config;
