cfg_select! {
    target_os = "linux" => {
        mod linux;
        pub use linux::*;
    }
    target_os = "macos" => {
        mod macos;
        pub use macos::*;
    }
    _ => {
        compile_error!("Unsupported target platform");
    }
}
