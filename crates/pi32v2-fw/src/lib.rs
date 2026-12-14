// SPDX-License-Identifier: BlueOak-1.0.0
//! The firmware-image layer: what to do with the megabytes once you can
//! decode the bytes.
//!
//! `pi32v2-dis` answers "what instruction is this?" and `pi32v2-emu` answers
//! "what does it compute?". Neither answers the first question you actually
//! have when somebody hands you a flash dump off a device, which is **where
//! in these sixteen megabytes is there any code at all**, and the several
//! that follow it: which of those bytes are reachable, what do they call,
//! which hardware do they touch, and what changed since the last version.
//!
//! This crate answers those, and it answers them *with the decoder* rather
//! than with magic numbers. The region classifier's strongest signal is not
//! entropy — entropy cannot tell compiled code from a compressed blob — it is
//! whether the branch targets the decoder resolves land on instruction
//! boundaries the same decoder found. Data does not have self-consistent
//! control flow. See [`class`] for the measurement and [`class::Scores`] for
//! what each component is worth.
//!
//! Nothing here is told the format of anybody's container. A vendor image is
//! a header this crate has never seen wrapped around regions it can
//! recognise, so the design is deliberately inverted: describe what the bytes
//! *are*, offset by offset, and let the operator decide what the container
//! must therefore be. [`container`] goes as far as structure discovery —
//! finding the record tables that name those regions — and stops before
//! claiming to know a format it has not been shown.

#![forbid(unsafe_code)]

pub mod cfg;
pub mod class;
pub mod container;
pub mod diff;
pub mod image;
pub mod json;
pub mod loadaddr;
pub mod mmio;
pub mod strings;
pub mod xref;

// The fixtures the firmware layer is measured against, including a region of
// real vendor-compiled code. Test-only so that `pi32fw` does not carry a
// kilobyte of sample firmware in its binary.
#[cfg(test)]
pub mod testdata;

pub use class::{Class, Scores};
pub use image::{Image, Region};
