//! Effects. tachyonfx's API breaks often, so every call sits behind `fx`; views and the pane only ever
//! talk to `fx::Fx`, plus the pure material functions it exposes. Every effect is a pure function of
//! (area, t) over a buffer the widgets already drew.
pub mod ambient;
pub mod boot;
pub mod canvas;
pub mod eggs;
pub mod fx;
pub mod glyphs;
pub mod logo;
pub mod noise;
pub mod palette;
pub mod particles;
pub mod perf;
pub mod rain;
pub mod ripple;
pub mod three_d;
pub mod transitions;
