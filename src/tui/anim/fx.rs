//! The `fx` API surface. Every effect in the main TUI and `beskar pane` goes through `Fx`. Effects
//! only decorate: widgets render the final text first, and a cancelled effect or `--calm` still
//! leaves a complete UI. `Fx::new` starts at `Caps::default()` (no colour, calm forced), so nothing
//! animates until [`Fx::set_caps`].
use super::ambient;
use super::boot::{self, BootLine};
use super::canvas::Canvas;
use super::eggs::{self, AnvilKeys};
use super::logo;
use super::palette::{FxPalette, Ink};
use super::particles;
use super::perf::{self, Governor, Link};
use super::rain;
use super::ripple;
use super::three_d::{self, Camera};
use super::transitions as tr;
use crate::tui::caps::{Caps, ColorTier};
use crate::tui::theme::{mix_rgb, to_rgb, Theme, Token};
use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier};
use std::time::Duration;

/// Every effect the UI can ask for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FxKind {
    /// ~2.4 s forge sequence over the whole screen; any key skips, `--no-splash` turns it off
    BootForge,
    /// signature effects
    /// one steel-sheen pass across the area (900–1400 ms)
    Sheen,
    /// the full logotype at the area's top left, bevel light on its 20 s loop
    Emboss,
    /// a ripple across the area (900 ms), splashed near the top where a new finding lands
    Ripple,
    /// a fire bed along the area's bottom with embers and sparks rising (continuous)
    Embers,
    /// one spark burst from the area's bottom centre (1400 ms)
    Sparks,
    /// steam rising from the area's bottom edge (1800 ms)
    Steam,
    /// the text drawn in the area locks in left to right through a hex scramble
    DecryptReveal,
    /// data rain built from the hunt's real ports (plus [`Fx::set_hunt_words`]), behind text
    DataRain { ports: Vec<u16> },
    /// lane lifecycle, over the lane's row (use [`Fx::lane`] to give the note cell too)
    LaneStart,
    LaneFinish,
    LaneFail,
    LaneReadyForWbird,
    LaneCancelled,
    /// > 3 findings within 1 s show as one batched reveal ("+7 findings") on the area's row
    FindingsBatch { count: u32 },
    /// opt-in screensaver: retro grid, raymarched ingot and the 3D logotype
    Screensaver,
    // --- additions ---
    /// the forge rail on the area's first row (continuous)
    ForgeRail,
    /// one fast gradient pass through an event title (1200 ms)
    GradientText,
    /// a light pulse along a connector `path` (1300 ms); `arrive` gets a gold sheen
    Beam { path: Vec<(u16, u16)>, arrive: Option<Rect> },
    /// the first screen's breathing dot grid (continuous)
    AnimatedGrid,
    /// a list's first fill: rows slide in from the right, staggered
    ListEntrance,
    /// a re-sort: rows glide from `from` to `to` (row offsets in the area)
    ListReorder { moves: Vec<(u16, u16)> },
    /// the bento summary's cards enter one after another
    BentoEntrance { cards: Vec<Rect> },
    /// "contract closed": confetti and the gold chip (2400 ms)
    Confetti,
    /// light rays behind the about-screen logo (continuous)
    LightRays,
    /// the screensaver's perspective floor (continuous)
    RetroGrid,
    /// characters on a tilted ring, the about screen's idle indicator (continuous)
    SpinningText { text: String },
    /// resume an engagement: streaks from the centre (600 ms)
    Warp,
    /// the raymarched ingot, centred in the area (at most 72×26; continuous)
    Ingot,
    /// the extruded, spinning logotype, centred in the area (continuous)
    Text3D,
    /// easter eggs: the anvil strikes the header logo at the area's top left
    Anvil,
    /// a wanted notice for 4 s when an engagement passes 100 open ports
    Wanted { target: String, open_ports: u32 },
    /// a hunt that ends with zero findings
    Tumbleweed,
    /// 00:00–04:00: cooler palette, dimmer embers, a quip on the area's row (continuous)
    NightShift,
    /// a padlock opens on an anonymous-access finding (area ≥ 10×6)
    OpenLock,
    /// a steaming mug after an hour on the hunt (continuous)
    LongHaul,
}

/// Identifies a running effect so it can be cancelled (e.g. a skipped boot).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FxHandle(pub u64);

/// A unique key: a new effect under a key replaces the running one, so a lane's transitions never
/// stack.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FxKey(pub String);

impl FxKey {
    /// The key of a lane's transitions.
    pub fn lane(id: &str) -> FxKey {
        FxKey(format!("lane:{id}"))
    }
}

impl From<&str> for FxKey {
    fn from(s: &str) -> FxKey {
        FxKey(s.to_string())
    }
}

/// Adaptive step-down: fps first, then colour steps, then ambient density. `Calm` is `--calm`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Quality {
    #[default]
    Full,
    ReducedFps,
    ReducedColor,
    ReducedAmbient,
    Calm,
}

/// What the render loop measured for one frame; drives the step-down and step-up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameStats {
    pub frame_time: Duration,
    pub bytes: usize,
}

/// At most this many tachyonfx transitions run at once outside the splash.
pub const MAX_TACHYON: usize = 4;
/// A cancelled data rain thins out over this long.
pub const RAIN_FADE_MS: f32 = 400.0;

#[derive(Clone, Debug)]
struct Running {
    handle: u64,
    key: Option<FxKey>,
    kind: FxKind,
    area: Rect,
    /// the note cell of a lane transition
    note: Option<Rect>,
    start: Duration,
    /// set when a fading effect was cancelled
    ending: Option<Duration>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Layer {
    Background,
    Transition,
    Particle,
    Overlay,
}

fn layer(k: &FxKind) -> Layer {
    use FxKind::*;
    match k {
        BootForge | Wanted { .. } | Confetti => Layer::Overlay,
        Embers | Sparks | Steam | Anvil | OpenLock => Layer::Particle,
        Sheen | Ripple | DecryptReveal | LaneStart | LaneFinish | LaneFail | LaneReadyForWbird | LaneCancelled | FindingsBatch { .. } | GradientText | Beam { .. } | ListEntrance | ListReorder { .. } | BentoEntrance { .. } => {
            Layer::Transition
        }
        _ => Layer::Background,
    }
}

fn tachyon(k: &FxKind) -> bool {
    matches!(k, FxKind::LaneStart | FxKind::LaneFinish | FxKind::LaneReadyForWbird | FxKind::LaneCancelled)
}

fn egg(k: &FxKind) -> bool {
    matches!(k, FxKind::Anvil | FxKind::Wanted { .. } | FxKind::Tumbleweed | FxKind::NightShift | FxKind::OpenLock | FxKind::LongHaul)
}

/// Kinds that still draw something in calm (a static frame, a rule, the text of an egg).
fn has_calm_form(k: &FxKind) -> bool {
    use FxKind::*;
    matches!(
        k,
        BootForge
            | Emboss
            | ForgeRail
            | FindingsBatch { .. }
            | Screensaver
            | AnimatedGrid
            | Confetti
            | RetroGrid
            | SpinningText { .. }
            | Ingot
            | Text3D
            | Wanted { .. }
            | Tumbleweed
            | NightShift
            | OpenLock
            | LongHaul
    )
}

/// Optional effects, skipped on the last rung of the step-down.
fn optional(k: &FxKind) -> bool {
    matches!(k, FxKind::Warp | FxKind::LightRays | FxKind::AnimatedGrid)
}

/// The life of an effect in ms (`None`: until cancelled).
fn duration_ms(k: &FxKind, area: Rect) -> Option<f32> {
    use FxKind::*;
    Some(match k {
        BootForge => boot::DURATION_MS,
        Sheen => sheen_ms(area.width),
        Ripple => 900.0,
        Sparks => 1400.0,
        Steam => 1800.0,
        DecryptReveal => tr::decrypt_ms(area.width),
        LaneStart => tr::START_MS,
        LaneFinish => tr::FINISH_MS + 300.0,
        LaneFail => tr::FAIL_MS,
        LaneReadyForWbird => tr::READY_MS,
        LaneCancelled => tr::CANCEL_MS,
        FindingsBatch { .. } => tr::BATCH_SWEEP_MS + tr::BATCH_HOLD_MS,
        GradientText => 1200.0,
        Beam { .. } => 1700.0,
        ListEntrance => tr::list_ms(area.height),
        ListReorder { .. } => tr::LIST_ROW_MS,
        BentoEntrance { cards } => tr::bento_ms(cards.len()),
        Confetti => 2400.0,
        Warp => 600.0,
        Anvil => eggs::ANVIL_MS,
        Wanted { .. } => eggs::WANTED_MS,
        Tumbleweed => eggs::TUMBLEWEED_MS,
        OpenLock => eggs::OPEN_LOCK_MS,
        Emboss | Embers | DataRain { .. } | Screensaver | ForgeRail | AnimatedGrid | LightRays | RetroGrid | SpinningText { .. } | Ingot | Text3D | NightShift | LongHaul => return None,
    })
}

fn sheen_ms(w: u16) -> f32 {
    (900.0 + w as f32 * 8.0).clamp(900.0, 1400.0)
}

/// The rightmost cells of a row, the note cell when the view gave none.
fn default_note(row: Rect) -> Rect {
    let w = row.width.min(15);
    Rect::new(row.right() - w, row.y, w, row.height.min(1))
}

/// The effect manager. One per App (and one per pane).
#[derive(Debug)]
pub struct Fx {
    calm: bool,
    easter_eggs: bool,
    quality: Quality,
    next_handle: u64,
    clock: Duration,
    caps: Caps,
    theme: Option<Theme>,
    pal: FxPalette,
    running: Vec<Running>,
    gov: Governor,
    overlay: bool,
    boot_lines: Vec<BootLine>,
    hunt_words: Vec<String>,
    camera: Camera,
    anvil_keys: AnvilKeys,
    seed: u64,
}

impl Default for Fx {
    fn default() -> Self {
        Fx::new(false)
    }
}

impl Fx {
    /// `calm`: no ambient effects, instant transitions, at most 3 flashes/s, high contrast; eggs keep
    /// only their text. Starts at the most conservative caps until [`Fx::set_caps`].
    pub fn new(calm: bool) -> Fx {
        let caps = Caps::default();
        let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos() as u64 ^ d.as_secs()).unwrap_or(1);
        Fx {
            calm,
            easter_eggs: true,
            quality: if calm { Quality::Calm } else { Quality::Full },
            next_handle: 0,
            clock: Duration::ZERO,
            caps,
            theme: None,
            pal: FxPalette::new(&Theme::new(caps.color, calm), caps.glyphs),
            running: Vec::new(),
            gov: Governor::new(Link::Local),
            overlay: false,
            boot_lines: boot::default_lines(),
            hunt_words: Vec::new(),
            camera: Camera::default(),
            anvil_keys: AnvilKeys::default(),
            seed,
        }
    }

    /// An `Fx` for a terminal: its caps and theme in one go.
    pub fn for_terminal(calm: bool, theme: &Theme, caps: Caps) -> Fx {
        let mut fx = Fx::new(calm);
        fx.set_caps(caps);
        fx.set_theme(theme);
        fx
    }

    /// The terminal's colour and glyph tier, and its link (SSH or tmux start at 20 fps,
    /// `Caps::starting_fps`).
    pub fn set_caps(&mut self, caps: Caps) {
        self.caps = caps;
        let link = if caps.ssh {
            Link::Ssh
        } else if caps.tmux {
            Link::Tmux
        } else {
            Link::Local
        };
        if self.gov.link() != link {
            self.gov = Governor::new(link);
        }
        self.rebuild_palette();
    }

    /// The theme (and its tier and calm flag) the effects paint with.
    pub fn set_theme(&mut self, theme: &Theme) {
        self.theme = Some(*theme);
        self.rebuild_palette();
    }

    fn rebuild_palette(&mut self) {
        let theme = self.theme.unwrap_or_else(|| Theme::new(self.caps.color, self.calm));
        let mut pal = FxPalette::new(&theme, self.caps.glyphs);
        pal.set_calm(self.calm);
        pal.set_steps(self.gov.rung().steps);
        pal.set_night(self.pal.night());
        self.pal = pal;
    }

    /// Easter eggs on (default) or off (a config key).
    pub fn set_easter_eggs(&mut self, on: bool) {
        self.easter_eggs = on;
    }

    /// The boot lines (version, profile, lanes armed, store, target). One may be swapped for a
    /// rare line in about 1 of 40 launches.
    pub fn set_boot_lines(&mut self, lines: Vec<BootLine>) {
        self.boot_lines = lines;
    }

    /// Seed for the rare boot line and other per-launch choices (tests pin it).
    pub fn set_seed(&mut self, seed: u64) {
        self.seed = seed;
    }

    /// Services and hostnames the data rain draws its glyphs from, besides the ports.
    pub fn set_hunt_words(&mut self, words: Vec<String>) {
        self.hunt_words = words;
    }

    /// The about screen and screensaver camera (drag, wheel, Space).
    pub fn camera_mut(&mut self) -> &mut Camera {
        &mut self.camera
    }

    /// F12: the render overlay.
    pub fn toggle_overlay(&mut self) {
        self.overlay = !self.overlay;
    }
    pub fn overlay(&self) -> bool {
        self.overlay
    }

    /// Calm by flag, by theme or forced by the tier (no colour).
    pub fn effective_calm(&self) -> bool {
        self.calm || self.pal.calm()
    }

    /// The effect clock: the sum of every `elapsed` given to [`Fx::render`].
    pub fn clock(&self) -> Duration {
        self.clock
    }

    /// The palette effects paint with (for views drawing materials themselves).
    pub fn palette(&self) -> &FxPalette {
        &self.pal
    }

    /// The animation clock's rate after the step-down (30, 20 or 12 fps).
    pub fn fps(&self) -> u32 {
        self.gov.rung().fps
    }

    /// The interval between animation frames.
    pub fn frame_interval(&self) -> Duration {
        Duration::from_millis(1000 / self.fps() as u64)
    }

    /// The step-down rung, 0 (full) to 6.
    pub fn step(&self) -> usize {
        self.gov.step()
    }

    /// Start an effect over `area`. In calm, an effect with no calm form ends at once (its
    /// handle is valid but never running).
    pub fn spawn(&mut self, kind: FxKind, area: Rect) -> FxHandle {
        self.start(None, kind, area, None)
    }

    /// Start an effect under a key, replacing whatever runs under it.
    pub fn spawn_keyed(&mut self, key: FxKey, kind: FxKind, area: Rect) -> FxHandle {
        self.running.retain(|r| r.key.as_ref() != Some(&key));
        self.start(Some(key), kind, area, None)
    }

    /// Keep a continuous effect running under `key`: same kind only moves its area with the layout;
    /// otherwise it starts. Views call this every frame for the rail, the rain, etc.
    pub fn ensure(&mut self, key: FxKey, kind: FxKind, area: Rect) -> FxHandle {
        if let Some(r) = self.running.iter_mut().find(|r| r.key.as_ref() == Some(&key) && r.ending.is_none()) {
            if r.kind == kind {
                r.area = area;
                return FxHandle(r.handle);
            }
        }
        self.spawn_keyed(key, kind, area)
    }

    /// A lane transition over its `row`, with its `note` cell: the fail reason types into it, `+N`
    /// floats from it and the READY chip slides into it. Keyed by the lane id, so a lane's transitions
    /// replace each other.
    pub fn lane(&mut self, lane_id: &str, kind: FxKind, row: Rect, note: Rect) -> FxHandle {
        let key = FxKey::lane(lane_id);
        self.running.retain(|r| r.key.as_ref() != Some(&key));
        self.start(Some(key), kind, row, Some(note))
    }

    fn start(&mut self, key: Option<FxKey>, kind: FxKind, area: Rect, note: Option<Rect>) -> FxHandle {
        self.next_handle += 1;
        let handle = self.next_handle;
        if egg(&kind) && !self.easter_eggs {
            return FxHandle(handle);
        }
        if self.effective_calm() && !has_calm_form(&kind) {
            return FxHandle(handle);
        }
        if tachyon(&kind) {
            let live: Vec<usize> = self.running.iter().enumerate().filter(|(_, r)| tachyon(&r.kind)).map(|(i, _)| i).collect();
            if live.len() >= MAX_TACHYON {
                self.running.remove(live[0]);
            }
        }
        if kind == FxKind::BootForge {
            self.boot_lines = boot::with_rare(std::mem::take(&mut self.boot_lines), self.seed);
        }
        self.running.push(Running { handle, key, kind, area, note, start: self.clock, ending: None });
        FxHandle(handle)
    }

    /// Stop an effect. A data rain thins out over 400 ms; everything else ends now.
    pub fn cancel(&mut self, handle: FxHandle) {
        let now = self.clock;
        self.running.retain_mut(|r| {
            if r.handle != handle.0 {
                return true;
            }
            if matches!(r.kind, FxKind::DataRain { .. }) && r.ending.is_none() && !self.calm {
                r.ending = Some(now);
                return true;
            }
            false
        });
    }

    /// Stop whatever runs under a key.
    pub fn cancel_key(&mut self, key: &FxKey) {
        let handles: Vec<u64> = self.running.iter().filter(|r| r.key.as_ref() == Some(key)).map(|r| r.handle).collect();
        for h in handles {
            self.cancel(FxHandle(h));
        }
    }

    /// Move a running effect (the layout changed under it).
    pub fn retarget(&mut self, handle: FxHandle, area: Rect) {
        if let Some(r) = self.running.iter_mut().find(|r| r.handle == handle.0) {
            r.area = area;
        }
    }

    pub fn is_running(&self, handle: FxHandle) -> bool {
        self.running.iter().any(|r| r.handle == handle.0)
    }

    /// Is the boot sequence on screen? (Any key then skips it.)
    pub fn boot_running(&self) -> bool {
        self.running.iter().any(|r| r.kind == FxKind::BootForge)
    }

    /// Any key during the boot: skip to the panes.
    pub fn skip_boot(&mut self) {
        self.running.retain(|r| r.kind != FxKind::BootForge);
    }

    /// Feed a typed character to the eggs; returns true if it struck the anvil on `header_logo`.
    pub fn key(&mut self, ch: char, header_logo: Rect) -> bool {
        let t = self.clock.as_secs_f32() * 1000.0;
        if self.anvil_keys.push(ch, t) {
            self.spawn_keyed(FxKey::from("egg:anvil"), FxKind::Anvil, header_logo);
            return true;
        }
        false
    }

    /// Time until the next running effect ends, so a calm or idle loop can redraw then.
    pub fn wake_in(&self) -> Option<Duration> {
        self.running
            .iter()
            .filter_map(|r| {
                let life = if r.ending.is_some() { Some(RAIN_FADE_MS) } else { duration_ms(&r.kind, r.area) }?;
                let from = r.ending.unwrap_or(r.start);
                let end = from + Duration::from_secs_f32(life / 1000.0);
                Some(end.saturating_sub(self.clock))
            })
            .min()
    }

    fn age_ms(&self, r: &Running) -> f32 {
        self.clock.saturating_sub(r.start).as_secs_f32() * 1000.0
    }

    fn done(&self, r: &Running) -> bool {
        if let Some(end) = r.ending {
            return self.clock.saturating_sub(end).as_secs_f32() * 1000.0 >= RAIN_FADE_MS;
        }
        duration_ms(&r.kind, r.area).is_some_and(|d| self.age_ms(r) >= d)
    }

    /// Apply every running effect to the frame buffer, advanced by `elapsed` wall-clock time.
    pub fn render(&mut self, buf: &mut Buffer, area: Rect, elapsed: Duration) {
        self.clock += elapsed;
        let keep: Vec<bool> = self.running.iter().map(|r| !self.done(r)).collect();
        let mut i = 0;
        self.running.retain(|_| {
            i += 1;
            keep[i - 1]
        });
        let area = area.intersection(buf.area);
        if area.is_empty() || (self.running.is_empty() && !self.overlay) {
            return;
        }
        let night = self.running.iter().any(|r| r.kind == FxKind::NightShift);
        let mut pal = self.pal;
        pal.set_night(night);
        pal.set_steps(self.gov.rung().steps);
        let mut order: Vec<&Running> = self.running.iter().collect();
        order.sort_by_key(|r| (layer(&r.kind), r.handle));
        for r in order {
            self.render_one(r, buf, area, &pal);
        }
        if night && pal.rich() {
            cool(buf, area, &pal);
        }
        if self.overlay {
            perf::overlay(&mut Canvas::new(buf, area, &pal), &self.gov);
        }
    }

    fn render_one(&self, r: &Running, buf: &mut Buffer, clip: Rect, pal: &FxPalette) {
        use FxKind::*;
        let t = self.age_ms(r);
        let calm = pal.calm();
        let area = r.area.intersection(clip);
        if area.is_empty() && !matches!(r.kind, Beam { .. } | BentoEntrance { .. }) {
            return;
        }
        let rung = self.gov.rung();
        if optional(&r.kind) && !rung.optional {
            return;
        }
        let density = rung.density;
        let heat = if pal.night() { 0.5 } else { 1.0 };
        let seed = (r.handle as u32).wrapping_mul(2_654_435_761);
        let note = r.note.unwrap_or_else(|| default_note(area));
        let (x, y, w, h) = (area.x as i32, area.y as i32, area.width as i32, area.height as i32);
        match &r.kind {
            BootForge => {
                let under: Vec<Cell> = (area.top()..area.bottom()).flat_map(|yy| (area.left()..area.right()).map(move |xx| (xx, yy))).map(|p| buf[p].clone()).collect();
                boot::draw(&mut Canvas::new(buf, area, pal), t, &self.boot_lines, &under, calm);
            }
            Sheen => {
                let pos = t / sheen_ms(area.width) * (w as f32 + 10.0) - 5.0;
                ambient::sheen_pass(&mut Canvas::new(buf, area, pal), pos, 4.0, Token::Beskar5, true);
            }
            Emboss => {
                let u = t.rem_euclid(10_000.0);
                let sheen = (!calm && u < 1200.0).then(|| u / 1200.0 * (logo::SLAB.w() as f32 + 20.0) - 10.0);
                logo::draw_slab(&mut Canvas::new(buf, area, pal), x, y, logo::bevel_angle(t, calm), sheen);
            }
            Ripple => {
                let (cx, cy) = ((w as f32 / 2.0).min(14.0), if h > 2 { 1.0 } else { 0.0 });
                ripple::apply(&mut Canvas::new(buf, area, pal), cx, cy, t, 900.0);
            }
            Embers => {
                let mut c = Canvas::new(buf, area, pal);
                let bed = h.min(3);
                particles::fire(&mut c, x, y + h - bed, w, bed, t, heat);
                let n = ((46.0 * density * heat) as usize).max(1);
                particles::sparks(&mut c, x, y, w, (h - 2).max(1), t, &particles::Sparks { n, oy: Some(((h - 2).max(1) * 4) as f32), ..particles::Sparks::default() });
            }
            Sparks => {
                let o = particles::Sparks { burst: true, point: Some((w as f32 / 2.0, h as f32 - 0.5)), spread: 40.0, ..particles::Sparks::default() };
                particles::sparks(&mut Canvas::new(buf, area, pal), x, y, w, h, t, &o);
            }
            Steam => {
                let fade = ((1800.0 - t) / 600.0).clamp(0.0, 1.0);
                let n = (46.0 * density * fade) as usize;
                particles::steam(&mut Canvas::new(buf, area, pal), x, y, w, h, t, &particles::Steam { n, ..particles::Steam::default() });
            }
            DecryptReveal => tr::decrypt(buf, area, t, pal, r.handle as i64),
            DataRain { ports } => {
                let glyphs = rain::pool(ports, &self.hunt_words);
                let fade = r.ending.map(|e| 1.0 - self.clock.saturating_sub(e).as_secs_f32() * 1000.0 / RAIN_FADE_MS).unwrap_or(1.0);
                rain::draw(&mut Canvas::new(buf, area, pal), &glyphs, t, rain::DENSITY * density, fade);
            }
            LaneStart => tr::lane_start(buf, area, t, pal, seed),
            LaneFinish => tr::lane_finish(buf, area, note, t, pal, seed, clip),
            LaneFail => tr::lane_fail(buf, area, note, t, pal),
            LaneReadyForWbird => tr::lane_ready(buf, area, note, t, pal, seed),
            LaneCancelled => tr::lane_cancel(buf, area, t, pal, seed),
            FindingsBatch { count } => tr::batch_banner(buf, Rect::new(area.x, area.y, area.width, 1), *count, t, pal),
            Screensaver => screensaver(&mut Canvas::new(buf, area, pal), &self.camera, if calm { 0.0 } else { t }),
            ForgeRail => ambient::forge_rail(&mut Canvas::new(buf, area, pal), x, y, w, t, heat),
            GradientText => ambient::gradient_text(&mut Canvas::new(buf, area, pal), t),
            Beam { path, arrive } => {
                ambient::beam(&mut Canvas::new(buf, clip, pal), path, t);
                if let Some(a) = arrive {
                    if (1300.0..1700.0).contains(&t) {
                        ambient::sheen_pass(&mut Canvas::new(buf, a.intersection(clip), pal), (t - 1300.0) / 400.0 * 30.0, 3.0, Token::Gold, false);
                    }
                }
            }
            AnimatedGrid => ambient::grid(&mut Canvas::new(buf, area, pal), t),
            ListEntrance => tr::list_entrance(buf, area, t),
            ListReorder { moves } => tr::list_reorder(buf, area, moves, t),
            BentoEntrance { cards } => tr::bento_entrance(buf, cards, t, pal),
            Confetti => {
                let mut c = Canvas::new(buf, area, pal);
                if !calm {
                    particles::confetti(&mut c, x, y, w, h, t);
                }
                let (fg, bg) = (pal.tok(Token::OnAccent), pal.tok(Token::Gold));
                c.ctext(x as f32 + w as f32 / 2.0, y + h / 2, " CONTRACT CLOSED ", Some(fg), Some(bg), Modifier::BOLD);
            }
            LightRays => ambient::rays(&mut Canvas::new(buf, area, pal), t),
            RetroGrid => ambient::retro_grid(&mut Canvas::new(buf, area, pal), if calm { 0.0 } else { t }, (h * 2 / 5).max(1)),
            SpinningText { text } => ambient::spinning_text(&mut Canvas::new(buf, area, pal), text, if calm { 0.0 } else { t }),
            Warp => ambient::warp(&mut Canvas::new(buf, area, pal), t),
            Ingot => {
                let sub = centred(area, three_d::MAX_W, three_d::MAX_H);
                three_d::ingot(&mut Canvas::new(buf, sub, pal), &self.camera, self.camera.yaw_at(t, calm), t);
            }
            Text3D => {
                let sub = centred(area, 48, 4);
                three_d::text3d(&mut Canvas::new(buf, sub, pal), three_d::text3d_angle(t, calm));
            }
            Anvil => {
                let region = Rect::new(area.x, area.y, area.width, area.height.max(3) + 5).intersection(clip);
                eggs::anvil(&mut Canvas::new(buf, region, pal), t);
            }
            Wanted { target, open_ports } => eggs::wanted(&mut Canvas::new(buf, area, pal), target, *open_ports, t),
            Tumbleweed => eggs::tumbleweed(&mut Canvas::new(buf, area, pal), t),
            NightShift => eggs::night_shift(&mut Canvas::new(buf, area, pal), t),
            OpenLock => eggs::open_lock(&mut Canvas::new(buf, area, pal), t),
            LongHaul => eggs::long_haul(&mut Canvas::new(buf, area, pal), t),
        }
    }

    /// Feed the measurement of the last frame (frame time, bytes written).
    pub fn record_frame(&mut self, stats: FrameStats) {
        self.gov.record(stats.frame_time, stats.bytes, self.clock);
        self.pal.set_steps(self.gov.rung().steps);
        self.quality = if self.calm {
            Quality::Calm
        } else {
            match self.gov.step() {
                0 => Quality::Full,
                1 | 2 => Quality::ReducedFps,
                3 | 4 => Quality::ReducedColor,
                _ => Quality::ReducedAmbient,
            }
        };
    }

    pub fn quality(&self) -> Quality {
        self.quality
    }

    /// Does the loop need the animation clock (30 fps) rather than the idle clock (~1 Hz)? Calm never
    /// does: what calm draws is static (see [`Fx::wake_in`] for its endings).
    pub fn is_animating(&self) -> bool {
        !self.effective_calm() && self.running.iter().any(|r| r.kind != FxKind::NightShift)
    }

    // --- materials: drawn by views every frame, pure functions of the effect clock ---

    fn t_ms(&self) -> f32 {
        self.clock.as_secs_f32() * 1000.0
    }

    /// The forge rail on one row (calm: a plain rule).
    pub fn draw_rail(&self, buf: &mut Buffer, row: Rect) {
        let heat = if self.night() { 0.5 } else { 1.0 };
        ambient::forge_rail(&mut Canvas::new(buf, row, &self.pal), row.x as i32, row.y as i32, row.width as i32, self.t_ms(), heat);
    }

    /// The header logotype at (x, y), with its idle sheen every 10 s.
    pub fn draw_header_logo(&self, buf: &mut Buffer, x: u16, y: u16) {
        let area = Rect::new(x, y, 42, 3).intersection(buf.area);
        let sheen = logo::header_idle_sheen(self.t_ms(), self.effective_calm());
        logo::draw_header(&mut Canvas::new(buf, area, &self.pal), x as i32, y as i32, sheen);
    }

    /// The full logotype at (x, y), bevel-lit (static at −135° in calm).
    pub fn draw_logo(&self, buf: &mut Buffer, x: u16, y: u16) {
        let area = Rect::new(x, y, 59, 6).intersection(buf.area);
        logo::draw_slab(&mut Canvas::new(buf, area, &self.pal), x as i32, y as i32, logo::bevel_angle(self.t_ms(), self.effective_calm()), None);
    }

    /// A progress track with its sheen every 3 s.
    pub fn draw_progress(&self, buf: &mut Buffer, row: Rect, p: f32) {
        ambient::progress_bar(&mut Canvas::new(buf, row, &self.pal), row.x as i32, row.y as i32, row.width as i32, p, self.t_ms());
    }

    /// Circular progress in a region, filled in `fill`.
    pub fn draw_ring(&self, buf: &mut Buffer, area: Rect, p: f32, fill: Token) {
        ambient::circular_progress(&mut Canvas::new(buf, area, &self.pal), p, fill);
    }

    /// The drop shadow of a floating rect (modal, popover, menu).
    pub fn draw_shadow(&self, buf: &mut Buffer, rect: Rect) {
        let clip = buf.area;
        ambient::drop_shadow(&mut Canvas::new(buf, clip, &self.pal), rect.x as i32, rect.y as i32, rect.width as i32, rect.height as i32);
    }

    /// The ready_for_wbird beacon colour now (steady gold in calm).
    pub fn beacon(&self) -> Color {
        let area = Rect::new(0, 0, 1, 1);
        let mut scratch = Buffer::empty(area);
        let c = Canvas::new(&mut scratch, area, &self.pal);
        self.pal.color(ambient::beacon(&c, self.t_ms()))
    }

    fn night(&self) -> bool {
        self.running.iter().any(|r| r.kind == FxKind::NightShift)
    }
}

/// A `max_w`×`max_h` rect centred in `area`.
fn centred(area: Rect, max_w: u16, max_h: u16) -> Rect {
    let (w, h) = (area.width.min(max_w), area.height.min(max_h));
    Rect::new(area.x + (area.width - w) / 2, area.y + (area.height - h) / 2, w, h)
}

/// The screensaver: retro grid floor, the ingot above it and the 3D logotype as its title.
pub fn screensaver(c: &mut Canvas, cam: &Camera, t: f32) {
    let (x, y, w, h) = (c.x0(), c.y0(), c.w(), c.h());
    let void = c.pal.tok(Token::Void);
    c.fill((x, y, w, h), ' ', Some(c.pal.tok(Token::Text)), Some(void));
    let calm = c.pal.calm();
    ambient::retro_grid(c, t, (h * 2 / 5).max(1));
    let area = c.clip;
    let ingot_area = centred(Rect::new(area.x, area.y + 3.min(area.height), area.width, area.height.saturating_sub(3)), three_d::MAX_W, three_d::MAX_H);
    let pal = c.pal;
    three_d::ingot(&mut Canvas::new(&mut *c.buf, ingot_area, pal), cam, cam.yaw_at(t, calm), t);
    let title = Rect::new(area.x + area.width.saturating_sub(48) / 2, area.y, area.width.min(48), area.height.min(4));
    three_d::text3d(&mut Canvas::new(&mut *c.buf, title, pal), three_d::text3d_angle(t, calm));
}

/// Night shift: cool the palette a touch (fg toward `ion`, bg toward `ion-deep`).
fn cool(buf: &mut Buffer, area: Rect, pal: &FxPalette) {
    let (ion, deep) = (pal.src(Token::Ion), pal.src(Token::IonDeep));
    for y in area.top()..area.bottom() {
        for x in area.left()..area.right() {
            let cell = &mut buf[(x, y)];
            if let Some(f) = to_rgb(cell.fg) {
                cell.fg = pal.color(Ink::rgb(mix_rgb(f, ion, 0.06)));
            }
            if let Some(b) = to_rgb(cell.bg) {
                cell.bg = pal.color(Ink::rgb(mix_rgb(b, deep, 0.08)));
            }
        }
    }
}

/// The tiers an effect can be tested in.
pub const TIERS: [ColorTier; 4] = [ColorTier::TrueColor, ColorTier::Ansi256, ColorTier::Ansi16, ColorTier::NoColor];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::caps::GlyphTier;

    fn live() -> Fx {
        let mut fx = Fx::new(false);
        fx.set_caps(Caps { color: ColorTier::TrueColor, glyphs: GlyphTier::A, ..Caps::default() });
        fx.set_seed(1);
        fx
    }

    fn ms(v: u64) -> Duration {
        Duration::from_millis(v)
    }

    #[test]
    fn starts_conservative_until_it_knows_the_terminal() {
        let mut fx = Fx::new(false);
        fx.spawn(FxKind::ForgeRail, Rect::new(0, 3, 80, 1));
        assert!(!fx.is_animating(), "no colour forces calm");
        assert_eq!(fx.quality(), Quality::Full);
        let mut fx = live();
        fx.spawn(FxKind::ForgeRail, Rect::new(0, 3, 80, 1));
        assert!(fx.is_animating());
    }

    #[test]
    fn effects_end_on_the_clock() {
        let mut fx = live();
        let area = Rect::new(0, 0, 40, 6);
        let h = fx.spawn(FxKind::Ripple, area);
        let mut buf = Buffer::empty(area);
        fx.render(&mut buf, area, ms(500));
        assert!(fx.is_running(h));
        fx.render(&mut buf, area, ms(500));
        assert!(!fx.is_running(h));
        assert!(!fx.is_animating());
    }

    #[test]
    fn keys_replace_instead_of_stacking() {
        let mut fx = live();
        let row = Rect::new(0, 5, 59, 1);
        let a = fx.lane("smb-spider", FxKind::LaneStart, row, row);
        let b = fx.lane("smb-spider", FxKind::LaneFinish, row, row);
        assert!(!fx.is_running(a) && fx.is_running(b));
        let r1 = fx.ensure(FxKey::from("rail"), FxKind::ForgeRail, Rect::new(0, 3, 80, 1));
        let r2 = fx.ensure(FxKey::from("rail"), FxKind::ForgeRail, Rect::new(0, 3, 120, 1));
        assert_eq!(r1, r2, "same kind under a key keeps running");
    }

    #[test]
    fn at_most_four_tachyon_transitions() {
        let mut fx = live();
        let hs: Vec<FxHandle> = (0..6).map(|i| fx.lane(&format!("l{i}"), FxKind::LaneStart, Rect::new(0, i, 50, 1), Rect::new(40, i, 10, 1))).collect();
        assert_eq!(hs.iter().filter(|h| fx.is_running(**h)).count(), MAX_TACHYON);
        assert!(fx.is_running(hs[5]) && !fx.is_running(hs[0]));
    }

    #[test]
    fn calm_drops_motion_and_keeps_static_forms() {
        let mut fx = Fx::new(true);
        fx.set_caps(Caps { color: ColorTier::TrueColor, glyphs: GlyphTier::A, ..Caps::default() });
        let area = Rect::new(0, 0, 80, 24);
        let sheen = fx.spawn(FxKind::Sheen, area);
        let batch = fx.spawn(FxKind::FindingsBatch { count: 7 }, area);
        let rail = fx.spawn(FxKind::ForgeRail, Rect::new(0, 3, 80, 1));
        assert!(!fx.is_running(sheen));
        assert!(fx.is_running(batch) && fx.is_running(rail));
        assert!(!fx.is_animating(), "calm frames are static");
        assert!(fx.wake_in().is_some_and(|d| d <= ms(3300)));
        let mut buf = Buffer::empty(area);
        fx.render(&mut buf, area, ms(16));
        assert!((0..80).all(|x| buf[(x, 3)].symbol() == "─"), "calm rail is a rule");
        assert_eq!(fx.quality(), Quality::Calm);
    }

    #[test]
    fn boot_covers_then_reveals_and_any_key_skips() {
        let mut fx = live();
        let area = Rect::new(0, 0, 80, 24);
        fx.spawn(FxKind::BootForge, area);
        assert!(fx.boot_running());
        let draw = |fx: &mut Fx, step: u64| {
            let mut buf = Buffer::empty(area);
            buf.set_string(1, 5, "LANES", ratatui::style::Style::default());
            fx.render(&mut buf, area, ms(step));
            buf.content().iter().map(|c| c.symbol()).collect::<String>()
        };
        assert!(!draw(&mut fx, 1000).contains("LANES"));
        fx.skip_boot();
        assert!(!fx.boot_running());
        assert!(draw(&mut fx, 16).contains("LANES"));
    }

    #[test]
    fn rain_fades_when_cancelled() {
        let mut fx = live();
        let area = Rect::new(0, 0, 40, 10);
        let h = fx.spawn(FxKind::DataRain { ports: vec![22, 445] }, area);
        let mut buf = Buffer::empty(area);
        fx.render(&mut buf, area, ms(500));
        fx.cancel(h);
        assert!(fx.is_running(h), "fading");
        fx.render(&mut buf, area, ms(450));
        assert!(!fx.is_running(h));
    }

    #[test]
    fn eggs_follow_the_flag_and_the_anvil_keys() {
        let mut fx = live();
        let logo = Rect::new(2, 0, 42, 3);
        assert!(!"forg".chars().any(|c| fx.key(c, logo)));
        assert!(fx.key('e', logo));
        fx.set_easter_eggs(false);
        let h = fx.spawn(FxKind::Tumbleweed, Rect::new(0, 0, 40, 8));
        assert!(!fx.is_running(h));
    }

    #[test]
    fn step_down_reaches_quality() {
        let mut fx = live();
        let area = Rect::new(0, 0, 10, 2);
        let mut buf = Buffer::empty(area);
        for _ in 0..300 {
            fx.render(&mut buf, area, ms(40));
            fx.record_frame(FrameStats { frame_time: ms(70), bytes: 1000 });
        }
        assert_eq!(fx.quality(), Quality::ReducedAmbient);
        assert_eq!(fx.fps(), 12);
        assert_eq!(fx.palette().steps(), 24);
    }

    #[test]
    fn ssh_caps_start_at_twenty_fps() {
        let mut fx = Fx::new(false);
        fx.set_caps(Caps { color: ColorTier::Ansi256, glyphs: GlyphTier::A, ssh: true, ..Caps::default() });
        assert_eq!(fx.fps(), 20);
        assert_eq!(fx.frame_interval(), ms(50));
    }

    #[test]
    fn every_kind_renders_in_every_tier_without_panicking() {
        let kinds = all_kinds();
        for tier in TIERS {
            for glyphs in [GlyphTier::A, GlyphTier::B, GlyphTier::C] {
                for calm in [false, true] {
                    let mut fx = Fx::new(calm);
                    fx.set_caps(Caps { color: tier, glyphs, ..Caps::default() });
                    fx.set_seed(1);
                    let area = Rect::new(0, 0, 100, 34);
                    for (i, k) in kinds.iter().enumerate() {
                        fx.spawn(k.clone(), sub_area(i, area));
                    }
                    fx.toggle_overlay();
                    let mut buf = Buffer::empty(area);
                    for _ in 0..4 {
                        fx.render(&mut buf, area, ms(170));
                    }
                    // the theme's final pass runs last in every draw
                    Theme::new(tier, calm).finalize(&mut buf, area, glyphs);
                    if glyphs == GlyphTier::C {
                        assert!(buf.content().iter().all(|c| c.symbol().is_ascii()), "{tier:?} ascii");
                    }
                    if tier == ColorTier::NoColor {
                        assert!(buf.content().iter().all(|c| c.fg == Color::Reset && c.bg == Color::Reset), "no colour");
                    }
                    if tier == ColorTier::Ansi256 {
                        assert!(buf.content().iter().all(|c| !matches!(c.fg, Color::Rgb(..)) && !matches!(c.bg, Color::Rgb(..))), "256 tier emits indexed colours only");
                    }
                }
            }
        }
    }

    fn sub_area(i: usize, area: Rect) -> Rect {
        let cols = 4u16;
        let (cw, ch) = (area.width / cols, area.height / 9);
        Rect::new((i as u16 % cols) * cw, (i as u16 / cols) * ch, cw, ch.max(3))
    }

    pub(crate) fn all_kinds() -> Vec<FxKind> {
        vec![
            FxKind::BootForge,
            FxKind::Sheen,
            FxKind::Emboss,
            FxKind::Ripple,
            FxKind::Embers,
            FxKind::Sparks,
            FxKind::Steam,
            FxKind::DecryptReveal,
            FxKind::DataRain { ports: vec![22, 139, 445] },
            FxKind::LaneStart,
            FxKind::LaneFinish,
            FxKind::LaneFail,
            FxKind::LaneReadyForWbird,
            FxKind::LaneCancelled,
            FxKind::FindingsBatch { count: 7 },
            FxKind::Screensaver,
            FxKind::ForgeRail,
            FxKind::GradientText,
            FxKind::Beam { path: vec![(1, 1), (2, 1), (3, 1)], arrive: Some(Rect::new(4, 0, 8, 2)) },
            FxKind::AnimatedGrid,
            FxKind::ListEntrance,
            FxKind::ListReorder { moves: vec![(0, 2)] },
            FxKind::BentoEntrance { cards: vec![Rect::new(0, 0, 10, 4)] },
            FxKind::Confetti,
            FxKind::LightRays,
            FxKind::RetroGrid,
            FxKind::SpinningText { text: " BESKAR · HUNTING ·".into() },
            FxKind::Warp,
            FxKind::Ingot,
            FxKind::Text3D,
            FxKind::Anvil,
            FxKind::Wanted { target: "10.129.100.177".into(), open_ports: 104 },
            FxKind::Tumbleweed,
            FxKind::NightShift,
            FxKind::OpenLock,
            FxKind::LongHaul,
        ]
    }
}
