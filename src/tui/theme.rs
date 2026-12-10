use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, BorderType, Borders};

pub const BG: Color = Color::Rgb(10, 12, 14);
pub const SURFACE: Color = Color::Rgb(16, 20, 26);
pub const BORDER: Color = Color::Rgb(48, 60, 72);
pub const BORDER_ACTIVE: Color = Color::Rgb(0, 230, 118);

pub const GREEN: Color = Color::Rgb(0, 230, 118);
pub const DIM_GREEN: Color = Color::Rgb(0, 155, 80);
pub const CYAN: Color = Color::Rgb(0, 212, 255);
pub const AMBER: Color = Color::Rgb(255, 179, 0);
pub const RED: Color = Color::Rgb(255, 77, 109);
pub const TEXT: Color = Color::Rgb(222, 234, 226);
pub const MUTED: Color = Color::Rgb(120, 136, 148);
pub const ROW_HIGHLIGHT: Color = Color::Rgb(24, 34, 40);

pub fn base_style() -> Style {
    Style::default().fg(TEXT).bg(BG)
}

pub fn surface_style() -> Style {
    Style::default().fg(TEXT).bg(SURFACE)
}

pub fn title_style(active: bool) -> Style {
    if active {
        Style::default().fg(GREEN).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(CYAN).add_modifier(Modifier::BOLD)
    }
}

pub fn panel_block<'a>(title: &'a str, active: bool) -> Block<'a> {
    Block::default()
        .title(format!(" {title} "))
        .title_style(title_style(active))
        .borders(Borders::ALL)
        .border_type(BorderType::Plain)
        .border_style(Style::default().fg(if active { BORDER_ACTIVE } else { BORDER }))
        .style(surface_style())
}

pub fn badge_approved() -> Style {
    Style::default().fg(BG).bg(GREEN).add_modifier(Modifier::BOLD)
}

pub fn badge_pending() -> Style {
    Style::default().fg(BG).bg(AMBER).add_modifier(Modifier::BOLD)
}

pub fn badge_spent() -> Style {
    Style::default().fg(MUTED).bg(Color::Rgb(28, 34, 42))
}

pub fn badge_ragequit() -> Style {
    Style::default().fg(BG).bg(RED).add_modifier(Modifier::BOLD)
}

pub fn badge_hidden() -> Style {
    Style::default().fg(MUTED).bg(Color::Rgb(28, 34, 42))
}
