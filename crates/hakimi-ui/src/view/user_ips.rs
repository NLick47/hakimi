use windui::prelude::*;

use crate::app_state::{Action, UiSignals};
use crate::model::{UserIpDomain, UserIpEntry, UserIpGroup, UserIpProbe};
use crate::theme;
use crate::view::common::{ghost_button, pill_button, text_button};

fn primary(label: &'static str) -> Element {
    Element::button(label)
        .height(28)
        .min_width(96)
        .corner(5.0)
        .font_size(12.0)
        .bg(theme::ACCENT)
        .fg(Color::hex(0xFFFFFF))
}

/// A compact link-style action with its own colour, matching the mockup's
/// per-row 测试 / 编辑 / 删除 links.
fn action(label: impl Into<TextContent>, color: Color) -> Element {
    Element::row()
        .height(24)
        .min_width(40)
        .padding_xy(8, 0)
        .cross(Align::Center)
        .corner(5.0)
        .clickable()
        .on_click(|_| {})
        .child(
            Element::label(label)
                .font_size(12.5)
                .fg(color)
                .align(Align::Center),
        )
}

fn verdict(probe: Option<&UserIpProbe>) -> (String, Color) {
    match probe {
        Some(probe) if probe.pending => ("测试中…".to_string(), theme::ACCENT),
        Some(probe) => (
            probe.verdict_label(),
            if probe.ok { theme::OK } else { theme::DANGER },
        ),
        None => ("未测".to_string(), theme::TEXT_MUTED),
    }
}

fn inline_add_row(entry: &UserIpEntry, s: UiSignals, tx: Sender<Action>) -> Element {
    let host = entry.host.clone();
    let inline_ip = s.user_ip_inline_ip;
    let active_host = host.clone();
    let active = s
        .user_ip_inline_host
        .map(move |current| current == &active_host);
    let add_tx = tx.clone();
    let add_host = host.clone();
    let commit_tx = add_tx.clone();
    let commit_ip = inline_ip;
    let commit_host = add_host.clone();
    let cancel_tx = tx.clone();
    Element::row()
        .width_match()
        .height(34)
        .padding_edges(Insets {
            left: 2,
            right: 2,
            top: 3,
            bottom: 0,
        })
        .cross(Align::Center)
        .spacing(6)
        .visible_signal(active)
        .child(
            Element::text_input(inline_ip, "输入 IP")
                .weight(1.0)
                .height(28)
                .font_size(11.5)
                .corner(5.0)
                .on_commit(move |_| {
                    let ip = commit_ip.get().trim().to_string();
                    if !ip.is_empty() {
                        let _ = commit_tx.send(Action::UserIpInlineAdd {
                            host: commit_host.clone(),
                            ip,
                        });
                    }
                }),
        )
        .child(action("添加", theme::ACCENT).on_click(move |_| {
            let ip = inline_ip.get().trim().to_string();
            if !ip.is_empty() {
                let _ = add_tx.send(Action::UserIpInlineAdd {
                    host: add_host.clone(),
                    ip,
                });
            }
        }))
        .child(action("取消", theme::TEXT_MUTED).on_click(move |_| {
            let _ = cancel_tx.send(Action::UserIpInlineOpen(String::new()));
        }))
}

fn entry_card(entry: UserIpEntry, s: UiSignals, tx: Sender<Action>) -> Element {
    let host = entry.host.clone();
    let add_tx = tx.clone();
    let add_host = host.clone();
    let edit_tx = tx.clone();
    let edit_host = host.clone();
    let edit_action_tx = tx.clone();
    let edit_action_host = host.clone();
    let test_tx = tx.clone();
    let test_host = host.clone();
    let test_ips: Vec<String> = entry.ips.iter().map(|(ip, _)| ip.clone()).collect();
    let del_tx = tx.clone();
    let del_host = host.clone();

    let mut warning = entry.warn.clone().unwrap_or_default();
    if warning.is_empty() && !entry.routed {
        warning = if entry.site.is_some() {
            "站点未启用".to_string()
        } else {
            "未路由".to_string()
        };
    }
    let short_warning = !warning.is_empty() && warning.chars().count() <= 6;

    let mut head = Element::row()
        .width_match()
        .height(30)
        .cross(Align::Center)
        .spacing(4)
        .child(
            Element::stack()
                .height(28)
                .weight(1.0)
                .clickable()
                .on_click(move |_| {
                    let _ = edit_tx.send(Action::UserIpEdit {
                        host: edit_host.clone(),
                    });
                })
                .child(
                    Element::label(host.clone())
                        .font_size(13.5)
                        .font_weight(600)
                        .font_family(theme::mono_font())
                        .fg(theme::TEXT),
                ),
        );
    if short_warning {
        head = head.child(
            Element::label(warning.clone())
                .font_size(10.5)
                .fg(theme::WARN),
        );
    }
    head = head
        .child(action("＋ IP", theme::ACCENT).on_click(move |_| {
            let _ = add_tx.send(Action::UserIpInlineOpen(add_host.clone()));
        }))
        .child(action("测试", theme::TEXT_SECONDARY).on_click(move |_| {
            let _ = test_tx.send(Action::UserIpProbeAll {
                host: test_host.clone(),
                ips: test_ips.clone(),
            });
        }))
        .child(action("编辑", theme::TEXT_SECONDARY).on_click(move |_| {
            let _ = edit_action_tx.send(Action::UserIpEdit {
                host: edit_action_host.clone(),
            });
        }))
        .child(
            action(
                if entry.armed {
                    "确认删除"
                } else {
                    "删除"
                },
                theme::DANGER,
            )
            .on_click(move |_| {
                let _ = del_tx.send(Action::UserIpDelete(del_host.clone()));
            }),
        );

    let mut col = Element::col()
        .width_match()
        .bg(theme::CARD_BG)
        .border(theme::BORDER, 1)
        .corner(8.0)
        .padding_edges(Insets {
            left: 12,
            right: 12,
            top: 10,
            bottom: 10,
        })
        .margin_edges(Insets {
            left: 0,
            right: 0,
            top: 0,
            bottom: 8,
        })
        .child(head);

    if !warning.is_empty() && !short_warning {
        col = col.child(
            Element::row()
                .width_match()
                .padding_edges(Insets {
                    left: 0,
                    right: 0,
                    top: 1,
                    bottom: 5,
                })
                .child(Element::label(warning).font_size(11.0).fg(theme::WARN)),
        );
    }
    col = col.child(
        Element::leaf()
            .width_match()
            .height(1)
            .bg(theme::BORDER_SOFT)
            .margin_xy(0, 6),
    );

    for (ip, probe) in &entry.ips {
        let (label, color) = verdict(probe.as_ref());
        let ip_armed = entry.armed_ips.contains(ip);
        let retest_tx = tx.clone();
        let retest_host = host.clone();
        let retest_ip = ip.clone();
        let del_ip_tx = tx.clone();
        let del_ip_host = host.clone();
        let del_ip = ip.clone();
        col = col.child(
            Element::row()
                .width_match()
                .height(30)
                .cross(Align::Center)
                .spacing(8)
                .child(
                    Element::label(ip.clone())
                        .font_size(12.0)
                        .font_family(theme::mono_font())
                        .fg(theme::TEXT_BODY)
                        .weight(1.0),
                )
                .child(
                    Element::stack()
                        .height(20)
                        .clickable()
                        .on_click(move |_| {
                            let _ = retest_tx.send(Action::UserIpProbe {
                                host: retest_host.clone(),
                                ip: retest_ip.clone(),
                            });
                        })
                        .child(
                            Element::row()
                                .cross(Align::Center)
                                .child(Element::label(label).font_size(11.0).fg(color)),
                        ),
                )
                .child(
                    Element::icon_button("×")
                        .size(24, 24)
                        .corner(5.0)
                        .font_size(14.0)
                        .fg(if ip_armed {
                            theme::DANGER
                        } else {
                            theme::TEXT_MUTED
                        })
                        .tooltip(if ip_armed {
                            "再点一次删除"
                        } else {
                            "删除 IP"
                        })
                        .on_click(move |_| {
                            let _ = del_ip_tx.send(Action::UserIpDeleteIp {
                                host: del_ip_host.clone(),
                                ip: del_ip.clone(),
                            });
                        }),
                ),
        );
    }
    col.child(inline_add_row(&entry, s, tx))
}

fn group_card(group: UserIpGroup, s: UiSignals, tx: Sender<Action>) -> Element {
    let key = group.key.clone();
    let open = group.open;
    let site = group.site.clone();
    let domains = group.entries.len();
    let ips: usize = group.entries.iter().map(|entry| entry.ips.len()).sum();
    let working = group.working;
    let failed = group.failed;
    let pending = group.pending;
    let targets: Vec<(String, String)> = group
        .entries
        .iter()
        .flat_map(|entry| {
            entry
                .ips
                .iter()
                .map(move |(ip, _)| (entry.host.clone(), ip.clone()))
        })
        .collect();
    let toggle_tx = tx.clone();
    let toggle_key = key.clone();
    let probe_tx = tx.clone();

    let head = Element::row()
        .width_match()
        .height(38)
        .padding_xy(10, 0)
        .spacing(8)
        .cross(Align::Center)
        .bg(theme::TOOLBAR_BG)
        .border(theme::BORDER_SOFT, 1)
        .corner(6.0)
        .margin_edges(Insets {
            left: 0,
            right: 0,
            top: 2,
            bottom: 8,
        })
        .clickable()
        .on_click(move |_| {
            let _ = toggle_tx.send(Action::UserIpToggle(toggle_key.clone()));
        })
        .child(
            Element::label(if open { "▾" } else { "▸" })
                .width(16)
                .font_size(13.0)
                .fg(theme::TEXT_SECONDARY),
        )
        .child(
            Element::label(site)
                .font_size(13.5)
                .font_weight(600)
                .fg(theme::TEXT),
        )
        .child(
            Element::label(format!("{domains} 个域名 · {ips} 个 IP"))
                .font_size(11.5)
                .fg(theme::TEXT_MUTED),
        )
        .child(
            Element::label(if pending > 0 {
                format!("{pending} 测试中")
            } else if working > 0 || failed > 0 {
                format!("{working} 可用 · {failed} 失败")
            } else {
                "未测试".to_string()
            })
            .font_size(11.0)
            .fg(if pending > 0 {
                theme::ACCENT
            } else if failed > 0 {
                theme::DANGER
            } else if working > 0 {
                theme::OK
            } else {
                theme::TEXT_MUTED
            }),
        )
        .child(Element::flex_spacer())
        .child(
            action("测试本组", theme::ACCENT)
                .on_click(move |_| {
                    let _ = probe_tx.send(Action::UserIpProbeGroup {
                        targets: targets.clone(),
                    });
                }),
        );

    let mut col = Element::col().width_match().child(head);
    if open {
        for entry in group.entries {
            col = col.child(entry_card(entry, s, tx.clone()));
        }
    }
    col
}

fn section_header(s: UiSignals, tx: Sender<Action>) -> Element {
    let search = s.user_ips_search;
    let search_tx = tx.clone();
    let import_tx = tx.clone();
    let copy_tx = tx.clone();
    let add_tx = tx.clone();
    let probe_all_tx = tx.clone();
    let probe_progress = s.user_ip_probe_progress;
    let summary = s.user_ip_summary;
    let summary_visible = summary.map(|text| !text.is_empty());
    let toggle_tx = tx.clone();
    let toggle_all = s.user_ip_toggle_all;
    let toggle_visible = toggle_all.map(|text| !text.is_empty());
    let hit = s.user_ips_hit;
    let hit_visible = hit.map(|text| !text.is_empty());
    let progress = s.user_ip_probe_progress;
    let progress_visible = progress.map(|text| !text.is_empty());
    let notice = s.user_ip_notice;
    let notice_visible = notice.map(|text| !text.is_empty());
    let notice_tone = s.user_ip_notice_tone;
    let notice_role = s.user_ip_notice_tone.map(|tone| match *tone {
        1 => Role::Success,
        2 => Role::Danger,
        _ => Role::TextMuted,
    });
    let resume_tx = tx.clone();
    let resume = s.user_ip_return_to_editor;

    Element::col()
        .width_match()
        .spacing(6)
        .child(
            Element::row()
                .width_match()
                .height(24)
                .cross(Align::Center)
                .spacing(8)
                .visible_signal(resume)
                .child(
                    Element::label("站点编辑草稿已保留")
                        .font_size(11.0)
                        .fg(theme::TEXT_MUTED),
                )
                .child(Element::flex_spacer())
                .child(text_button("返回站点编辑", true).on_click(move |_| {
                    let _ = resume_tx.send(Action::UserIpResumeEditor);
                })),
        )
        .child(
            Element::row()
                .width_match()
                .height(32)
                .spacing(8)
                .cross(Align::Center)
                .child(
                    Element::text_input(search, "搜索域名 / 站点 / IP")
                        .weight(1.0)
                        .height(32)
                        .font_size(12.5)
                        .corner(6.0)
                        .on_commit(move |_| {
                            let _ = search_tx.send(Action::UserIpSearch(search.get()));
                        }),
                )
                .child(
                    pill_button("全部测试")
                        .enabled_when(move || probe_progress.get().is_empty())
                        .tooltip("并发测试全部手动 IP（最多 4 个同时）")
                        .on_click(move |_| {
                            let _ = probe_all_tx.send(Action::UserIpProbeAllGroups);
                        }),
                )
                .child(pill_button("导入").on_click(move |_| {
                    let _ = import_tx.send(Action::UserIpImportOpen);
                }))
                .child(pill_button("复制全部").on_click(move |_| {
                    let _ = copy_tx.send(Action::UserIpCopyAll);
                }))
                .child(primary("＋ 添加域名").on_click(move |_| {
                    let _ = add_tx.send(Action::UserIpAddOpen(true));
                })),
        )
        .child(
            Element::row()
                .width_match()
                .height(20)
                .spacing(8)
                .cross(Align::Center)
                .child(
                    Element::label_signal(summary)
                        .font_size(11.0)
                        .fg(theme::TEXT_MUTED)
                        .visible_signal(summary_visible),
                )
                .child(
                    Element::label_signal(progress)
                        .font_size(11.0)
                        .fg(theme::ACCENT)
                        .visible_signal(progress_visible),
                )
                .child(Element::flex_spacer())
                .child(
                    Element::stack()
                        .padding_xy(6, 0)
                        .clickable()
                        .visible_signal(toggle_visible)
                        .on_click(move |_| {
                            let _ = toggle_tx.send(Action::UserIpToggleAll);
                        })
                        .child(
                            Element::label_signal(toggle_all)
                                .font_size(11.0)
                                .fg(theme::ACCENT),
                        ),
                )
                .child(
                    Element::label_signal(hit)
                        .font_size(11.0)
                        .fg(theme::TEXT_MUTED)
                        .visible_signal(hit_visible),
                )
                .child(
                    Element::stack()
                        .height(20)
                        .padding_xy(8, 0)
                        .corner(10.0)
                        .bg_when(move || match notice_tone.get() {
                            2 => theme::DANGER_NOTICE_BG,
                            _ => theme::TOOLBAR_BG,
                        })
                        .border(theme::BORDER, 1)
                        .visible_signal(notice_visible)
                        .child(
                            Element::label_signal(notice)
                                .font_size(10.5)
                                .fg_role_signal(notice_role),
                        ),
                ),
        )
}

/// The custom-IP body inside Settings. It deliberately has no sidebar or page
/// chrome: Settings owns both, so this section only adds its toolbar and list.
pub fn section(s: UiSignals, tx: Sender<Action>) -> Element {
    let list_tx = tx.clone();
    let empty = s.user_ip_groups.map(|groups| groups.is_empty());
    let entries_present = s.user_ip_groups.map(|groups| !groups.is_empty());
    let list = Element::list_signal(
        s.user_ip_groups,
        |group| group.key.clone(),
        move |group| group_card(group, s, list_tx.clone()),
    )
    .width_match();
    let toolbar = Element::col()
        .width_match()
        .bg(theme::CARD_BG)
        .border(theme::BORDER, 1)
        .corner(8.0)
        .padding(12)
        .child(section_header(s, tx.clone()));
    Element::col()
        .width_match()
        .spacing(10)
        .child(toolbar)
        .child(
            Element::label_signal(s.user_ip_empty)
                .width_match()
                .font_size(12.0)
                .fg(theme::TEXT_MUTED)
                .text_align(Align::Center)
                .visible_when(move || empty.get()),
        )
        .child(
            Element::col()
                .width_match()
                .child(list)
                .visible_signal(entries_present),
        )
}

fn quick_pick(s: UiSignals, tx: Sender<Action>) -> Element {
    let editing = s.user_ip_editing;
    let domains = s.user_ip_domains;
    // The domain field doubles as the picker's filter: typing part of a host
    // or site name narrows the suggestions. The results area keeps a fixed
    // height so the IP field below does not jump while typing.
    let filtered = s.user_ip_add_host.map(move |query| {
        if editing.get() {
            return Vec::new();
        }
        let query = query.trim().to_lowercase();
        let mut matches: Vec<UserIpDomain> = domains
            .get()
            .into_iter()
            .filter(|domain| {
                query.is_empty()
                    || domain.pattern.to_lowercase().contains(&query)
                    || domain.site.to_lowercase().contains(&query)
            })
            .collect();
        let mut last_site = String::new();
        for domain in &mut matches {
            domain.show_site = domain.site != last_site;
            if domain.show_site {
                last_site = domain.site.clone();
            }
        }
        matches
    });
    let show = editing.map(move |editing| !*editing && !domains.get().is_empty());
    let pick_tx = tx;
    Element::col()
        .width_match()
        .spacing(5)
        .visible_signal(show)
        .child(
            Element::label("站点域名")
                .font_size(11.0)
                .fg(theme::TEXT_SECONDARY),
        )
        .child(
            Element::stack()
                .width_match()
                .bg(theme::TOOLBAR_BG)
                .corner(7.0)
                .border(theme::BORDER_SOFT, 1)
                .padding_xy(4, 4)
                .child(
                    Element::scroll().width_match().height(124).child(
                        Element::list_signal(
                            filtered,
                            |domain: &UserIpDomain| domain.pattern.clone(),
                            move |domain| {
                                let host = domain.pattern.clone();
                                let site = domain.site.clone();
                                let show_site = domain.show_site;
                                let pick_tx = pick_tx.clone();
                                let mut row = Element::row()
                                    .width_match()
                                    .height(24)
                                    .padding_xy(8, 0)
                                    .cross(Align::Center)
                                    .spacing(8)
                                    .corner(4.0)
                                    .clickable()
                                    .on_click(move |_| {
                                        let _ =
                                            pick_tx.send(Action::UserIpPickDomain(host.clone()));
                                    })
                                    .child(
                                        Element::label(domain.pattern.clone())
                                            .font_size(11.5)
                                            .font_family(theme::mono_font())
                                            .fg(theme::ACCENT)
                                            .weight(1.0),
                                    );
                                if show_site {
                                    row = row.child(
                                        Element::label(site).font_size(10.5).fg(theme::TEXT_MUTED),
                                    );
                                }
                                row
                            },
                        )
                        .width_match(),
                    ),
                ),
        )
}

fn editor_body(s: UiSignals, tx: Sender<Action>) -> Element {
    let host = s.user_ip_add_host;
    let host_tx = tx.clone();
    let ip = s.user_ip_add_ip;
    let test_tx = tx.clone();
    let draft = s.user_ip_draft_results;
    let binding = s.user_ip_add_route_warning;
    let binding_visible = binding.map(|text| !text.is_empty());
    let warning = s.user_ip_add_host.map(|host| {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        hakimi_core::user_ips::warn_for(&host)
            .unwrap_or("")
            .to_string()
    });
    let warning_visible = warning.map(|text| !text.is_empty());
    let error = s.user_ip_add_error;
    let error_visible = error.map(|text| !text.is_empty());

    Element::col()
        .width_match()
        .spacing(9)
        .child(
            Element::label("域名")
                .font_size(11.0)
                .fg(theme::TEXT_SECONDARY),
        )
        .child(
            Element::text_input(host, "github.com 或 *.example.com")
                .width_match()
                .height(34)
                .font_size(12.5)
                .corner(5.0)
                .on_commit(move |_| {
                    let _ = host_tx.send(Action::UserIpHostCommitted);
                }),
        )
        .child(
            Element::stack()
                .width_match()
                .padding_xy(9, 6)
                .corner(6.0)
                .bg(theme::WARN_BANNER_BG)
                .border(theme::WARN_BANNER_BORDER, 1)
                .visible_signal(warning_visible)
                .child(
                    Element::label_signal(warning)
                        .font_size(11.0)
                        .fg(theme::WARN_BANNER_TEXT),
                ),
        )
        .child(
            Element::label_signal(binding)
                .font_size(11.0)
                .fg(theme::WARN)
                .visible_signal(binding_visible),
        )
        .child(quick_pick(s, tx.clone()))
        .child(
            Element::label("IP 地址")
                .font_size(11.0)
                .fg(theme::TEXT_SECONDARY),
        )
        .child(
            Element::text_input(ip, "140.82.121.3\n140.82.121.4")
                .width_match()
                .height(92)
                .font_size(12.0)
                .corner(5.0)
                .multiline(),
        )
        .child(
            Element::row()
                .width_match()
                .height(24)
                .spacing(8)
                .cross(Align::Center)
                .child(text_button("测试", true).on_click(move |_| {
                    let _ = test_tx.send(Action::UserIpTestDraft);
                })),
        )
        .child(
            Element::col()
                .width_match()
                .corner(7.0)
                .border(theme::BORDER_SOFT, 1)
                .child(
                    Element::list_signal(
                        draft,
                        |(ip, _)| ip.clone(),
                        |(ip, probe)| {
                            let (label, color) = verdict(Some(&probe));
                            Element::row()
                                .width_match()
                                .height(22)
                                .padding_xy(9, 0)
                                .cross(Align::Center)
                                .spacing(8)
                                .child(
                                    Element::label(ip)
                                        .font_size(11.0)
                                        .font_family(theme::mono_font())
                                        .fg(theme::TEXT_BODY)
                                        .weight(1.0),
                                )
                                .child(Element::label(label).font_size(11.0).fg(color))
                        },
                    )
                    .width_match(),
                )
                .visible_when(move || !draft.get().is_empty()),
        )
        .child(
            Element::label_signal(error)
                .font_size(11.0)
                .fg(theme::DANGER)
                .visible_signal(error_visible),
        )
}

fn editor(s: UiSignals, tx: Sender<Action>) -> Element {
    let cancel_tx = tx.clone();
    let resume_tx = tx.clone();
    let scrim_tx = tx.clone();
    let save_tx = tx.clone();
    let close_tx = tx.clone();
    let title = s.user_ip_editing.map(|editing| {
        if *editing {
            "编辑手动 IP".to_string()
        } else {
            "添加手动 IP".to_string()
        }
    });
    let footer = Element::row()
        .width_match()
        .cross(Align::Center)
        .spacing(8)
        .child(Element::flex_spacer())
        .child(
            ghost_button("取消")
                .visible_signal(s.user_ip_return_to_editor.map(|returning| !*returning))
                .on_click(move |_| {
                    let _ = cancel_tx.send(Action::UserIpAddOpen(false));
                }),
        )
        .child(
            ghost_button("返回站点编辑")
                .visible_signal(s.user_ip_return_to_editor)
                .on_click(move |_| {
                    let _ = resume_tx.send(Action::UserIpResumeEditor);
                }),
        )
        .child(primary("保存并测试").on_click(move |_| {
            let _ = save_tx.send(Action::UserIpSave);
        }));
    let panel = Element::col()
        .width(540)
        .max_height(600)
        .spacing(10)
        .padding(18)
        .corner(8.0)
        .bg(theme::CARD_BG)
        .shadow(Shadow::new(0.0, 16.0, 44.0, theme::DIALOG_SHADOW))
        .child(
            Element::row()
                .width_match()
                .height(26)
                .cross(Align::Center)
                .child(
                    Element::label_signal(title)
                        .font_size(14.0)
                        .font_weight(500)
                        .fg(theme::TEXT)
                        .weight(1.0),
                )
                .child(
                    Element::stack()
                        .size(24, 24)
                        .corner(5.0)
                        .clickable()
                        .on_click(move |_| {
                            let _ = close_tx.send(Action::UserIpAddOpen(false));
                        })
                        .child(
                            Element::label("×")
                                .font_size(16.0)
                                .fg(theme::TEXT_MUTED)
                                .align(Align::Center),
                        ),
                ),
        )
        .child(
            Element::scroll()
                .width_match()
                .max_height(470)
                .child(editor_body(s, tx).width_match()),
        )
        .child(footer);
    Element::stack()
        .fill()
        .visible_signal(s.user_ip_add_open)
        .child(
            Element::stack()
                .fill()
                .bg(theme::SCRIM)
                .clickable()
                .on_click(move |_| {
                    let _ = scrim_tx.send(Action::UserIpAddOpen(false));
                }),
        )
        .child(panel.align(Align::Center))
}

fn import_dialog(s: UiSignals, tx: Sender<Action>) -> Element {
    let close_tx = tx.clone();
    let cancel_tx = tx.clone();
    let scrim_tx = tx.clone();
    let confirm_tx = tx.clone();
    let preview_tx = tx.clone();
    let text_tx = tx.clone();
    let replace = s.user_ip_import_replace;
    let replace_state = replace;
    let replace_tx = tx.clone();
    let text = s.user_ip_import_text;
    let error = s.user_ip_import_error;
    let error_visible = error.map(|text| !text.is_empty());
    let summary = s.user_ip_import_summary;
    let summary_visible = summary.map(|text| !text.is_empty());
    let summary_role = s.user_ip_import_blocked.map(|blocked| {
        if *blocked {
            Role::Danger
        } else {
            Role::TextMuted
        }
    });
    let panel = Element::col()
        .width(470)
        .max_height(520)
        .spacing(10)
        .padding(18)
        .corner(8.0)
        .bg(theme::CARD_BG)
        .shadow(Shadow::new(0.0, 16.0, 44.0, theme::DIALOG_SHADOW))
        .child(
            Element::row()
                .width_match()
                .height(26)
                .cross(Align::Center)
                .child(
                    Element::label("粘贴导入")
                        .font_size(14.0)
                        .font_weight(500)
                        .fg(theme::TEXT)
                        .weight(1.0),
                )
                .child(
                    Element::stack()
                        .size(24, 24)
                        .corner(5.0)
                        .clickable()
                        .on_click(move |_| {
                            let _ = close_tx.send(Action::UserIpImportClose);
                        })
                        .child(
                            Element::label("×")
                                .font_size(16.0)
                                .fg(theme::TEXT_MUTED)
                                .align(Align::Center),
                        ),
                ),
        )
        .child(
            Element::label("一行一条：域名 IP1, IP2 · # 开头为注释")
                .font_size(11.0)
                .fg(theme::TEXT_MUTED),
        )
        .child(
            Element::text_input(text, "github.com 140.82.121.3, 140.82.121.4")
                .width_match()
                .height(170)
                .font_size(12.0)
                .font_family(theme::mono_font())
                .corner(5.0)
                .multiline()
                .on_commit(move |_| {
                    let _ = text_tx.send(Action::UserIpImportPreview);
                }),
        )
        .child(
            Element::label_signal(error)
                .width_match()
                .font_size(11.0)
                .fg(theme::DANGER)
                .visible_signal(error_visible),
        )
        .child(
            Element::label_signal(summary)
                .width_match()
                .font_size(11.0)
                .fg_role_signal(summary_role)
                .visible_signal(summary_visible),
        )
        .child(
            Element::row()
                .width_match()
                .cross(Align::Center)
                .spacing(8)
                .child(
                    Element::checkbox("清空现有条目后导入", replace).on_toggle(move |_| {
                        let next = !replace_state.get();
                        replace_state.set(next);
                        let _ = replace_tx.send(Action::UserIpImportReplace(next));
                    }),
                )
                .child(Element::flex_spacer())
                .child(text_button("预览", true).on_click(move |_| {
                    let _ = preview_tx.send(Action::UserIpImportPreview);
                }))
                .child(ghost_button("取消").on_click(move |_| {
                    let _ = cancel_tx.send(Action::UserIpImportClose);
                }))
                .child(primary("确认导入").on_click(move |_| {
                    let _ = confirm_tx.send(Action::UserIpImportConfirm);
                })),
        );
    Element::stack()
        .fill()
        .visible_signal(s.user_ip_import_open)
        .child(
            Element::stack()
                .fill()
                .bg(theme::SCRIM)
                .clickable()
                .on_click(move |_| {
                    let _ = scrim_tx.send(Action::UserIpImportClose);
                }),
        )
        .child(panel.align(Align::Center))
}

pub fn editor_overlay(s: UiSignals, tx: Sender<Action>) -> Element {
    Element::stack()
        .fill()
        .child(editor(s, tx.clone()))
        .child(import_dialog(s, tx))
}
