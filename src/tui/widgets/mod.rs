//! Reusable widgets: every component of the design system as a function that draws into a `Canvas`
//! with a `Paint` (theme, glyph tier, clock). Widgets render the final text first; effects only
//! post-process. `beskar pane` reuses them.
pub mod canvas;
pub mod chrome;
pub mod containers;
pub mod controls;
pub mod feedback;
pub mod frame;
pub mod logo;
pub mod marquee;
pub mod paint;
pub mod rows;
pub mod spinner;

pub use canvas::{Area, Canvas};
pub use controls::Interaction;
pub use paint::Paint;
