//! `bmk-desktop`: the custodian's window (lot M4d). See src/lib.rs.

#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    bmk_desktop::run();
}
