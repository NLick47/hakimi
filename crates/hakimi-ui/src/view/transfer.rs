use windui::core::EventCtx;
use windui::prelude::*;

use crate::app_state::{Action, UiSignals};
use crate::theme;
use crate::view::common;

pub fn view(s: UiSignals, tx: Sender<Action>) -> Element {
    Element::stack()
        .fill()
        .child(export_panel(s, tx.clone()))
        .child(import_panel(s, tx))
}

fn header(title: &'static str, tx: Sender<Action>) -> Element {
    Element::col()
        .width_match()
        .bg(theme::TOOLBAR_BG)
        .child(
            Element::row()
                .width_match()
                .height(52)
                .padding_xy(20, 0)
                .cross(Align::Center)
                .child(
                    Element::label(title)
                        .font_size(15.0)
                        .font_weight(600)
                        .fg(theme::TEXT)
                        .weight(1.0),
                )
                .child(
                    Element::stack()
                        .size(26, 26)
                        .corner(6.0)
                        .clickable()
                        .on_click(move |_| {
                            let _ = tx.send(Action::CloseTransfer);
                        })
                        .child(
                            Element::label("✕")
                                .font_size(14.0)
                                .fg(theme::TEXT_MUTED)
                                .align(Align::Center),
                        ),
                ),
        )
        .child(Element::leaf().height(1).bg(theme::BORDER_SOFT))
}

fn footer(primary: Element, tx: Sender<Action>) -> Element {
    Element::row()
        .width_match()
        .bg(theme::TOOLBAR_BG)
        .padding_edges(Insets {
            left: 20,
            right: 20,
            top: 12,
            bottom: 16,
        })
        .spacing(8)
        .child(Element::leaf().weight(1.0).height(0))
        .child(ghost_button("取消", move |_| {
            let _ = tx.send(Action::CloseTransfer);
        }))
        .child(primary)
}

fn checkbox(checked: Signal<bool>) -> Element {
    Element::stack()
        .size(17, 17)
        .child(
            Element::leaf()
                .fill()
                .corner(4.0)
                .border(theme::BORDER_CHECK, 1)
                .bg(theme::CARD_BG),
        )
        .child(
            Element::leaf()
                .fill()
                .corner(4.0)
                .bg(theme::ACCENT)
                .visible_when(move || checked.get()),
        )
        .child(
            Element::label("✓")
                .font_size(11.0)
                .fg(theme::CARD_BG)
                .align(Align::Center)
                .visible_when(move || checked.get()),
        )
}

fn overlay(mode_signal: Signal<i32>, mode: i32, tx: Sender<Action>, panel: Element) -> Element {
    Element::stack()
        .fill()
        .visible_when(move || mode_signal.get() == mode)
        .child(
            Element::stack()
                .fill()
                .bg(theme::SCRIM)
                .clickable()
                .on_click(move |_| {
                    let _ = tx.send(Action::CloseTransfer);
                }),
        )
        .child(panel.align(Align::Center))
}

fn export_panel(s: UiSignals, tx: Sender<Action>) -> Element {
    let mode = s.transfer_mode;
    let selected = s.transfer_selected;
    let list_tx = tx.clone();
    let empty = s.sites_custom.map(|sites| sites.is_empty());
    let has_selection = s.transfer_selected.map(|ids| !ids.is_empty());
    let network = s.transfer_network;
    let error = s.transfer_error;
    let error_present = s.transfer_error;
    let all_tx = tx.clone();
    let none_tx = tx.clone();
    let net_tx = tx.clone();
    let copy_tx = tx.clone();

    let list = Element::col()
        .width_match()
        .corner(8.0)
        .border(theme::BORDER, 1)
        .child(
            Element::label("还没有自定义站点")
                .font_size(12.0)
                .fg(theme::TEXT_MUTED)
                .padding_xy(14, 16)
                .visible_when(move || empty.get()),
        )
        .child(
            Element::scroll().width_match().max_height(254).child(
                Element::list_signal(s.sites_custom, |site| site.id.clone(), move |site| {
                    site_row(site, selected, list_tx.clone())
                }),
            ),
        );

    let body = Element::col()
        .width_match()
        .padding_edges(Insets {
            left: 20,
            right: 20,
            top: 18,
            bottom: 8,
        })
        .child(
            Element::row()
                .width_match()
                .child(
                    Element::label("选择站点")
                        .font_size(12.0)
                        .font_weight(600)
                        .fg(theme::TEXT_BODY)
                        .weight(1.0),
                )
                .child(
                    Element::label_signal(s.transfer_count)
                        .font_size(11.0)
                        .fg(theme::TEXT_MUTED),
                ),
        )
        .child(Element::leaf().height(8))
        .child(list)
        .child(
            Element::row()
                .width_match()
                .padding_edges(Insets {
                    left: 0,
                    right: 0,
                    top: 10,
                    bottom: 0,
                })
                .spacing(4)
                .child(text_button("全选", move || {
                    let _ = all_tx.send(Action::TransferSelectAll(true));
                }))
                .child(text_button("全不选", move || {
                    let _ = none_tx.send(Action::TransferSelectAll(false));
                }))
                .child(Element::leaf().weight(1.0).height(0)),
        )
        .child(
            Element::leaf()
                .width_match()
                .height(1)
                .bg(theme::BORDER_SOFT)
                .margin_edges(Insets {
                    left: 0,
                    right: 0,
                    top: 12,
                    bottom: 6,
                }),
        )
        .child(
            Element::row()
                .padding_xy(6, 5)
                .corner(6.0)
                .cross(Align::Center)
                .spacing(9)
                .clickable()
                .on_click(move |_| {
                    let _ = net_tx.send(Action::ToggleTransferNetwork);
                })
                .child(checkbox(s.transfer_network))
                .child(
                    Element::label("同时导出网络设置")
                        .font_size(12.5)
                        .fg(theme::TEXT_BODY),
                )
                .child(
                    Element::label("DoH、目录、调优项")
                        .font_size(11.0)
                        .fg(theme::TEXT_MUTED),
                ),
        )
        .child(
            Element::label_signal(error)
                .font_size(11.5)
                .fg(theme::DANGER)
                .margin_edges(Insets {
                    left: 0,
                    right: 0,
                    top: 8,
                    bottom: 0,
                })
                .visible_signal(error_present.map(|text| !text.is_empty())),
        );

    let panel = Element::col()
        .width(560)
        .bg(theme::CARD_BG)
        .corner(12.0)
        .shadow(Shadow::new(0.0, 18.0, 48.0, theme::DIALOG_SHADOW))
        .child(header("导出配置", tx.clone()))
        .child(body)
        .child(footer(
            primary_button("复制文本", move |_| {
                let _ = copy_tx.send(Action::TransferCopy);
            })
            .enabled_when(move || has_selection.get() || network.get())
            .opacity_when(move || {
                if has_selection.get() || network.get() {
                    1.0
                } else {
                    0.45
                }
            }),
            tx.clone(),
        ));

    overlay(mode, 1, tx, panel)
}

fn site_row(site: crate::SiteData, selected: Signal<Vec<String>>, tx: Sender<Action>) -> Element {
    let id = site.id.clone();
    let click_id = site.id.clone();
    let checked = selected.map(move |ids| ids.iter().any(|current| current == &id));
    let domains = site
        .summary
        .split(" · ")
        .next()
        .unwrap_or_default()
        .to_string();
    let mut row = Element::row()
        .width_match()
        .height(42)
        .padding_xy(12, 0)
        .cross(Align::Center)
        .spacing(10)
        .clickable()
        .on_click(move |_| {
            let _ = tx.send(Action::ToggleTransferSite(click_id.clone()));
        })
        .child(checkbox(checked))
        .child(common::site_badge(
            crate::assets::site_logo(&site.icon_key),
            signal(site.initial.clone()),
            theme::from_hex(site.tile_hex),
        ))
        .child(
            Element::label(site.name.clone())
                .font_size(13.0)
                .fg(theme::TEXT)
                .weight(1.0)
                .truncate(Truncate::End),
        );
    if site.hidden {
        row = row.child(Element::label("已隐藏").font_size(10.0).fg(theme::WARN));
    }
    row.child(
        Element::label(domains)
            .font_size(11.0)
            .fg(theme::TEXT_MUTED),
    )
}

fn import_panel(s: UiSignals, tx: Sender<Action>) -> Element {
    let mode = s.transfer_mode;
    let import_tx = tx.clone();
    let error = s.transfer_error;
    let error_present = s.transfer_error;
    let input_present = s.transfer_input;

    let body = Element::col()
        .width_match()
        .padding_edges(Insets {
            left: 20,
            right: 20,
            top: 16,
            bottom: 8,
        })
        .child(
            Element::label("粘贴另一台设备复制的配置文本")
                .font_size(12.0)
                .fg(theme::TEXT_SOFT),
        )
        .child(Element::leaf().height(8))
        .child(
            Element::stack().width_match().height(200).child(
                Element::text_input(s.transfer_input, "在这里粘贴文本")
                    .fill()
                    .multiline()
                    .font_size(12.0)
                    .corner(6.0),
            ),
        )
        .child(
            Element::label("导入前自动备份当前配置")
                .font_size(11.0)
                .fg(theme::TEXT_MUTED)
                .margin_edges(Insets {
                    left: 0,
                    right: 0,
                    top: 6,
                    bottom: 0,
                }),
        )
        .child(
            Element::label_signal(error)
                .font_size(11.5)
                .fg(theme::DANGER)
                .margin_edges(Insets {
                    left: 0,
                    right: 0,
                    top: 8,
                    bottom: 0,
                })
                .visible_signal(error_present.map(|text| !text.is_empty())),
        );

    let panel = Element::col()
        .width(560)
        .bg(theme::CARD_BG)
        .corner(12.0)
        .shadow(Shadow::new(0.0, 18.0, 48.0, theme::DIALOG_SHADOW))
        .child(header("导入配置", tx.clone()))
        .child(body)
        .child(footer(
            primary_button("导入", move |_| {
                let _ = import_tx.send(Action::TransferImport);
            })
            .enabled_when(move || !input_present.get().trim().is_empty())
            .opacity_when(move || {
                if input_present.get().trim().is_empty() {
                    0.45
                } else {
                    1.0
                }
            }),
            tx.clone(),
        ));

    overlay(mode, 2, tx, panel)
}

fn text_button(label: &'static str, action: impl Fn() + 'static) -> Element {
    Element::row()
        .height(24)
        .padding_xy(8, 0)
        .cross(Align::Center)
        .corner(5.0)
        .clickable()
        .on_click(move |_| action())
        .child(
            Element::label(label)
                .font_size(12.0)
                .fg(theme::TEXT_SECONDARY)
                .align(Align::Center),
        )
}

fn ghost_button(label: &'static str, action: impl Fn(&mut EventCtx) + 'static) -> Element {
    Element::stack()
        .size(84, 36)
        .corner(8.0)
        .clickable()
        .on_click(action)
        .child(
            Element::leaf()
                .fill()
                .corner(8.0)
                .bg(theme::CARD_BG)
                .border(theme::BORDER_INPUT, 1),
        )
        .child(
            Element::label(label)
                .font_size(13.0)
                .fg(theme::TEXT_BODY)
                .align(Align::Center),
        )
}

fn primary_button(label: &'static str, action: impl Fn(&mut EventCtx) + 'static) -> Element {
    Element::stack()
        .size(96, 36)
        .corner(8.0)
        .clickable()
        .on_click(action)
        .child(
            Element::leaf()
                .fill()
                .corner(8.0)
                .bg_gradient(Gradient::linear(
                    (0.0, 0.0),
                    (0.0, 1.0),
                    vec![(0.0, Color::hex(0x446B8F)), (1.0, theme::ACCENT)],
                ))
                .shadow(Shadow::new(0.0, 2.0, 8.0, theme::HERO_SHADOW)),
        )
        .child(
            Element::label(label)
                .font_size(13.5)
                .font_weight(600)
                .fg(theme::HERO_TEXT)
                .align(Align::Center),
        )
}
