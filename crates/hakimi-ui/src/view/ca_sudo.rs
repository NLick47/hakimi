use windui::prelude::*;

use crate::app_state::{Action, UiSignals};
use crate::theme;
use crate::view::common::ghost_button;

pub(crate) fn ca_sudo_overlay(s: UiSignals, tx: Sender<Action>) -> Element {
    let cancel_tx = tx.clone();
    let submit_tx = tx.clone();
    let enter_tx = tx.clone();
    let dismiss_tx = tx;
    let panel = Element::col()
        .width(420)
        .bg(theme::CARD_BG)
        .corner(12.0)
        .shadow(Shadow::new(0.0, 18.0, 48.0, theme::DIALOG_SHADOW))
        .padding(24)
        .spacing(14)
        .child(
            Element::label("需要管理员权限")
                .font_size(16.0)
                .font_weight(600)
                .fg(theme::TEXT),
        )
        .child(
            Element::label_signal(s.ca_sudo_kind.map(|kind| match *kind {
                2 => "移除根证书需要系统管理员密码，密码不会被保存。".to_string(),
                3 => "修复根证书需要系统管理员密码，密码不会被保存。".to_string(),
                _ => "安装根证书需要系统管理员密码，密码不会被保存。".to_string(),
            }))
            .font_size(12.5)
            .fg(theme::TEXT_MUTED)
            .max_lines(2),
        )
        .child(
            Element::text_input(s.ca_sudo_password, "管理员密码")
                .password()
                .focus_when(s.ca_sudo_focus)
                .on_submit(move |_| {
                    let _ = enter_tx.send(Action::SubmitCaSudo);
                })
                .width_match()
                .height(38)
                .corner(8.0)
                .font_size(13.5),
        )
        .child(
            Element::label_signal(s.ca_sudo_error)
                .font_size(11.5)
                .fg(theme::WARN)
                .max_lines(2)
                .visible_signal(s.ca_sudo_error.map(|e| !e.is_empty())),
        )
        .child(
            Element::row()
                .width_match()
                .spacing(10)
                .cross(Align::End)
                .child(Element::leaf().weight(1.0))
                .child(ghost_button("取消").on_click(move |_| {
                    let _ = cancel_tx.send(Action::CloseCaSudo);
                }))
                .child(
                    Element::button(s.ca_sudo_kind.map(|kind| match *kind {
                        2 => "移除".to_string(),
                        3 => "修复".to_string(),
                        _ => "安装".to_string(),
                    }))
                    .height(34)
                    .corner(6.0)
                    .font_size(12.5)
                    .on_click(move |_| {
                        let _ = submit_tx.send(Action::SubmitCaSudo);
                    }),
                ),
        );

    Element::stack()
        .fill()
        .visible_signal(s.ca_sudo_open)
        .child(
            Element::stack()
                .fill()
                .bg(theme::SCRIM)
                .clickable()
                .on_click(move |_| {
                    let _ = dismiss_tx.send(Action::CloseCaSudo);
                }),
        )
        .child(panel.align(Align::Center))
}
