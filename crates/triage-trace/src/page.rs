//! The page in the terminal: a summary of a [`Trace`] for the first minutes of
//! a case. The files hold every row; whatever the page leaves out is counted
//! on it, with the name of the file that has it.
//!
//! What comes first and what is cut is decided in [`order`] alone. How long a
//! line is, and that text of the evidence cannot break one, is up to
//! [`text::Page`], which every line goes through.

use crate::{alike, Trace};
use logons::Entries;
use order::Judge;
use text::Page;

mod created;
mod detail;
mod entry;
mod first;
mod known;
mod logons;
mod makers;
mod order;
mod out;
mod prefetch;
mod programs;
mod rest;
mod taken;
mod tally;
mod text;
mod updaters;
mod user_services;
mod who;
mod windows;

pub use text::MIN_WIDTH;

#[derive(Debug, Clone, Copy)]
pub struct PageOptions {
    /// Also what is hidden as routine, after the rest of each section.
    pub all: bool,
    /// Whether labels are bold. No meaning is in that alone.
    pub color: bool,
    /// How many columns a line can have; below [`MIN_WIDTH`] it is that.
    pub width: usize,
}

/// The page, each line of it with its line feed.
pub fn render(trace: &Trace, opts: &PageOptions) -> String {
    let lines = alike(trace, &trace.groups);
    let mut judge = Judge::new(trace);
    let entries = Entries::new(trace, &lines, &mut judge, opts.all);
    let mut page = Page::new(opts);
    first::head(&mut page, trace, &entries, &judge);
    logons::print(&mut page, trace, &entries, &judge);
    out::print(&mut page, trace, (&entries, &judge), opts.all);
    rest::next(&mut page, trace, &entries);
    rest::gaps(&mut page, trace, &entries, opts.all);
    page.finish()
}

#[cfg(test)]
mod tests;
