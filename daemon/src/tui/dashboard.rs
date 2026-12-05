use crate::config::DEFAULT_DATABASE_PATH;
use crate::controller::Store;
use crate::net::telemetry::TelemetryCollector;
use anyhow::{bail, Result};
use crossterm::{
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Gauge, List, ListItem, Paragraph, Row, Sparkline, Table},
    Terminal,
};
use std::io::{self, IsTerminal};
use std::path::Path;
use std::time::{Duration, Instant};

pub struct TuiDashboard;

impl TuiDashboard {
    pub fn run() -> Result<()> {
        if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
            bail!("interactive TUI requires a terminal (TTY); run `wirenet status` or `wirenet --help` instead");
        }

        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;

        let res = Self::run_app(&mut terminal);

        let _ = disable_raw_mode();
        let _ = execute!(
            terminal.backend_mut(),
            LeaveAlternateScreen,
            DisableMouseCapture
        );
        let _ = terminal.show_cursor();

        res
    }

    fn run_app<B: ratatui::backend::Backend>(terminal: &mut Terminal<B>) -> Result<()> {
        const TICK_RATE: Duration = Duration::from_millis(500);
        const PULSE_FRAMES: [&str; 4] = ["●", "◉", "○", "◉"];

        let mut collector = TelemetryCollector::new("wg0");
        let db_path = Path::new(DEFAULT_DATABASE_PATH);
        let mut frame_idx: usize = 0;
        let mut last_collect = Instant::now() - TICK_RATE;
        let mut force_refresh = true;
        let mut cached_data: Option<(String, crate::net::telemetry::TelemetrySnapshot)> = None;

        loop {
            let mut needs_redraw = false;

            if force_refresh || last_collect.elapsed() >= TICK_RATE {
                let (tracked_ports, shield_cfg, summary_line) = if db_path.exists() {
                    Store::open(db_path)
                        .ok()
                        .and_then(|s| s.state().ok())
                        .map(|st| {
                            let ports: Vec<u16> = st
                                .mappings
                                .iter()
                                .filter(|m| m.enabled)
                                .map(|m| m.public_port)
                                .collect();
                            let online_nodes = st.node_heartbeats.iter().filter(|h| h.online).count();
                            let info = format!(
                                "Nodes: {}/{} online | Mappings: {} | Bans: {}",
                                online_nodes,
                                st.nodes.len(),
                                st.mappings.len(),
                                st.bans.len()
                            );
                            (ports, Some(st.shield_mode), info)
                        })
                        .unwrap_or_else(|| (Vec::new(), None, "Desired state DB empty".to_string()))
                } else {
                    (Vec::new(), None, "Standalone / Node telemetry".to_string())
                };

                let tele = collector.collect(&tracked_ports, shield_cfg.as_deref());
                cached_data = Some((summary_line, tele));
                last_collect = Instant::now();
                force_refresh = false;
                frame_idx = (frame_idx + 1) % PULSE_FRAMES.len();
                needs_redraw = true;
            }

            if needs_redraw {
                if let Some((ref summary_line, ref tele)) = cached_data {
                    let elapsed = tele.uptime_seconds;
                    let packet_data: Vec<u64> = tele.traffic_history.clone();
                    let pulse_icon = if tele.status == "ONLINE" {
                        PULSE_FRAMES[frame_idx]
                    } else {
                        "●"
                    };

                    terminal.draw(|f| {
                        let size = f.size();
                        if size.height < 12 || size.width < 30 {
                            let msg = Paragraph::new("Terminal too small for WireNet TUI (min 30x12). Press [Q] to quit.")
                                .style(Style::default().fg(Color::Yellow));
                            f.render_widget(msg, size);
                            return;
                        }
                        let chunks = Layout::default()
                            .direction(Direction::Vertical)
                            .margin(1)
                            .constraints([
                                Constraint::Length(4), // Header
                                Constraint::Length(4), // Throughput Sparkline + Gauge
                                Constraint::Length(5), // Protection & Kernel Counters
                                Constraint::Length(7), // Live Connected Real Player IPs
                                Constraint::Min(5),    // Packet Event Log
                                Constraint::Length(2), // Footer
                            ])
                            .split(size);

                        let status_style = match tele.status.as_str() {
                            "ONLINE" => Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
                            "DEGRADED" => Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                            _ => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                        };

                        let title = Paragraph::new(vec![
                            Line::from(vec![
                                Span::styled(
                                    " WireNet ",
                                    Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                                ),
                                Span::raw(format!("── {} ({summary_line})", tele.os_name)),
                            ]),
                            Line::from(vec![
                                Span::styled(" Link: ", Style::default().fg(Color::Gray)),
                                Span::styled(format!("{} {}", pulse_icon, tele.status), status_style),
                                Span::styled(
                                    format!(
                                        "  │  Uptime: {:02}:{:02}:{:02}  │  Active Players: {}",
                                        elapsed / 3600,
                                        (elapsed % 3600) / 60,
                                        elapsed % 60,
                                        tele.active_players.len()
                                    ),
                                    Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                                ),
                            ]),
                        ])
                        .block(Block::default().borders(Borders::ALL).title(" WireNet Live Engine "));
                        f.render_widget(title, chunks[0]);

                        let sub_chunks = Layout::default()
                            .direction(Direction::Horizontal)
                            .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
                            .split(chunks[1]);

                        let max_scale = (*packet_data.iter().max().unwrap_or(&10)).max(20);
                        let sparkline = Sparkline::default()
                            .block(Block::default().borders(Borders::ALL).title(format!(
                                " {} Throughput: {} pkts/s (Total: {}) ",
                                tele.interface.name, tele.interface.current_pps, tele.interface.total_packets
                            )))
                            .style(Style::default().fg(if tele.interface.current_pps > 0 {
                                Color::Green
                            } else {
                                Color::Cyan
                            }))
                            .data(&packet_data)
                            .max(max_scale);
                        f.render_widget(sparkline, sub_chunks[0]);

                        let gauge = Gauge::default()
                            .block(Block::default().borders(Borders::ALL).title(" Tunnel Load "))
                            .gauge_style(Style::default().fg(Color::Cyan).bg(Color::DarkGray))
                            .percent(tele.interface.load_percentage.min(100));
                        f.render_widget(gauge, sub_chunks[1]);

                        let fw = &tele.firewall;
                        let stats = Paragraph::new(vec![
                            Line::from(vec![
                                Span::styled(" Shield     : ", Style::default().fg(Color::Yellow)),
                                Span::styled(&tele.protection.shield_mode, Style::default().fg(Color::Green)),
                            ]),
                            Line::from(vec![
                                Span::styled(" Kernel NFT : ", Style::default().fg(Color::Yellow)),
                                Span::styled(
                                    format!(
                                        "accept={} | drop(ban={} rate={} inv={} unmap={} direct={}) | ct={}",
                                        fw.accepted_packets,
                                        fw.dropped_banned_packets,
                                        fw.dropped_ratelimit_packets,
                                        fw.dropped_invalid_packets,
                                        fw.dropped_unmapped_packets,
                                        fw.dropped_direct_node_packets,
                                        tele.protection.conntrack_count
                                    ),
                                    Style::default().fg(Color::Cyan),
                                ),
                            ]),
                        ])
                        .block(Block::default().borders(Borders::ALL).title(" Kernel Firewall & DDoS Shield "));
                        f.render_widget(stats, chunks[2]);

                        let rows: Vec<Row> = if tele.active_players.is_empty() {
                            vec![Row::new(vec![
                                format!("Listening on {} kernel fastpath...", tele.interface.name),
                                "-".to_string(),
                                "-".to_string(),
                                "TCP/UDP".to_string(),
                                "IDLE".to_string(),
                            ])
                            .style(Style::default().fg(Color::DarkGray))]
                        } else {
                            tele.active_players
                                .iter()
                                .map(|c| {
                                    Row::new(vec![
                                        c.client_ip.clone(),
                                        c.client_port.to_string(),
                                        c.game_port.to_string(),
                                        c.protocol.clone(),
                                        c.state.clone(),
                                    ])
                                    .style(Style::default().fg(Color::Green))
                                })
                                .collect()
                        };

                        let table = Table::new(
                            rows,
                            [
                                Constraint::Percentage(30),
                                Constraint::Percentage(15),
                                Constraint::Percentage(15),
                                Constraint::Percentage(15),
                                Constraint::Percentage(25),
                            ],
                        )
                        .header(
                            Row::new(vec![
                                "Real Player IP",
                                "Src Port",
                                "Game Port",
                                "Protocol",
                                "State",
                            ])
                            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                        )
                        .block(
                            Block::default()
                                .borders(Borders::ALL)
                                .title(" Live Connected Player IPs (Zero-Proxy Real IP) "),
                        );
                        f.render_widget(table, chunks[3]);

                        let log_items: Vec<ListItem> = if tele.packet_events.is_empty() {
                            vec![ListItem::new(Line::from(Span::styled(
                                "  > Waiting for connection events on kernel fastpath...",
                                Style::default().fg(Color::DarkGray),
                            )))]
                        } else {
                            tele.packet_events
                                .iter()
                                .rev()
                                .map(|ev| {
                                    let style = match ev.event_type.as_str() {
                                        "CONNECTED" => Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
                                        "TRAFFIC" => Style::default().fg(Color::Cyan),
                                        _ => Style::default().fg(Color::Yellow),
                                    };
                                    ListItem::new(Line::from(vec![
                                        Span::styled(format!("  [{}] ", ev.timestamp), Style::default().fg(Color::DarkGray)),
                                        Span::styled(format!("[{}] ", ev.event_type), style),
                                        Span::styled(&ev.message, Style::default().fg(Color::White)),
                                    ]))
                                })
                                .collect()
                        };

                        let list = List::new(log_items)
                            .block(Block::default().borders(Borders::ALL).title(" Real-Time Event Log "));
                        f.render_widget(list, chunks[4]);

                        let footer = Paragraph::new(" [Q] / [Esc] Quit  │  [R] Refresh immediately ")
                            .style(Style::default().fg(Color::DarkGray));
                        f.render_widget(footer, chunks[5]);
                    })?;
                }
            }

            // Drain queued input events until the next telemetry tick so mouse/key bursts
            // never cause 100% CPU spin or flicker.
            while let Some(remaining) = TICK_RATE.checked_sub(last_collect.elapsed()) {
                if !event::poll(remaining)? {
                    break;
                }
                match event::read()? {
                    Event::Key(key) if key.kind == KeyEventKind::Press => match key.code {
                        KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => return Ok(()),
                        KeyCode::Char('r') | KeyCode::Char('R') => {
                            force_refresh = true;
                            break;
                        }
                        _ => {}
                    },
                    Event::Resize(_, _) => {
                        // Force immediate redraw at new dimensions on next loop pass.
                        last_collect = Instant::now() - TICK_RATE;
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
}
