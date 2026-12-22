use super::probe::warm_with_retry;
use super::*;

#[cfg(test)]
mod status_snapshot_tests {
    use super::*;
    use crate::cache::LastGoodEntry;
    use crate::config::{DomainRule, GroupConfig, RoutePolicy, VerifyMode};
    use crate::status::DomainDiagnostics;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A failed first warm attempt must not keep the concurrency permit while
    /// its retry delay is just a timer. Otherwise the retry sleeps of all
    /// failing hosts serialize behind the Semaphore instead of overlapping.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn warm_retry_releases_the_slot_during_backoff() {
        let semaphore = Arc::new(Semaphore::new(1));
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_for_task = attempts.clone();
        let semaphore_for_task = semaphore.clone();
        let task = tokio::spawn(async move {
            warm_with_retry(
                permit,
                semaphore_for_task,
                Duration::from_millis(300),
                move || {
                    let attempts = attempts_for_task.clone();
                    async move {
                        attempts.fetch_add(1, Ordering::Relaxed);
                        false
                    }
                },
            )
            .await
        });

        let deadline = Instant::now() + Duration::from_secs(1);
        while attempts.load(Ordering::Relaxed) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(attempts.load(Ordering::Relaxed), 1);

        // The first attempt failed and the task is in its retry delay. The
        // permit must already be free for another host to start warming.
        let extra = loop {
            match semaphore.clone().try_acquire_owned() {
                Ok(permit) => break permit,
                Err(_) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                Err(error) => panic!("the retry delay must release its permit: {error}"),
            }
        };
        drop(extra);

        assert!(!task.await.unwrap());
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
    }

    fn record(status: &StatusStore, domain: &str) {
        status.record(DomainDiagnostics {
            group: Some("test".into()),
            domain: domain.into(),
            state: crate::status::State::Normal,
            strategy: None,
            configured_modes: Vec::new(),
            ip: Some("93.184.216.34".parse().unwrap()),
            ip_source: None,
            doh_source: None,
            latency_ms: Some(120),
            last_check: crate::util::now(),
            catalog_version: 1,
            cache: crate::strategy::CacheStatus::None,
            error: None,
            detail: None,
            attempts: Vec::new(),
            suggestions: Vec::new(),
        });
    }

    /// The polled snapshot carries the diagnostics of the groups' exact
    /// domains, because that is all the UI shows.  The export keeps every
    /// known domain.
    #[test]
    fn the_polled_snapshot_only_carries_the_groups_domains() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .config()
            .mutate(|config| {
                config.groups.clear();
                config.groups.push(GroupConfig {
                    id: "test".into(),
                    name: "Test".into(),
                    domains: vec![DomainRule::new("a.test"), DomainRule::new("*.wild.test")],
                    enabled: true,
                    homepage: None,
                    default_route: RoutePolicy::auto(),
                    verify: VerifyMode::Real,
                    hidden: false,
                });
                Ok(())
            })
            .unwrap();
        record(&runtime.status, "a.test");
        record(&runtime.status, "b.wild.test");
        record(&runtime.status, "other.test");

        let value = runtime.status_json();
        let domains: Vec<&str> = value["domains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| record["domain"].as_str().unwrap())
            .collect();
        assert_eq!(domains, vec!["a.test"], "only the exact group domains");
        // The counts still cover every known domain.
        assert_eq!(value["counts"]["total"], 3);

        let full = runtime.status_provider.snapshot_json_full();
        let domains: Vec<&str> = full["domains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| record["domain"].as_str().unwrap())
            .collect();
        assert_eq!(
            domains,
            vec!["a.test", "b.wild.test", "other.test"],
            "the export keeps every known domain, sorted"
        );

        // The domain-set cache is keyed by the config revision: adding an
        // exact domain must show its diagnostics on the very next poll.
        runtime
            .config()
            .mutate(|config| {
                config.groups[0].domains.push(DomainRule::new("c.test"));
                Ok(())
            })
            .unwrap();
        record(&runtime.status, "c.test");
        let value = runtime.status_json();
        let domains: Vec<&str> = value["domains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| record["domain"].as_str().unwrap())
            .collect();
        assert_eq!(domains, vec!["a.test", "c.test"]);
    }

    /// The poll the desktop UI runs every second on its own thread.
    #[test]
    #[ignore = "micro benchmark"]
    fn bench_status_json_at_scale() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .config()
            .mutate(|config| {
                config.groups.clear();
                for group in 0..32 {
                    let domains = (0..64)
                        .map(|index| DomainRule::new(format!("site{index}.group{group}.test")))
                        .collect();
                    config.groups.push(GroupConfig {
                        id: format!("group{group}"),
                        name: format!("Group {group}"),
                        domains,
                        enabled: true,
                        homepage: None,
                        default_route: RoutePolicy::auto(),
                        verify: VerifyMode::Real,
                        hidden: false,
                    });
                }
                Ok(())
            })
            .unwrap();
        for group in 0..32 {
            for index in 0..64 {
                record(&runtime.status, &format!("site{index}.group{group}.test"));
            }
        }
        // Warm the domain-set cache the way the first real poll does.
        let _ = runtime.status_json();
        crate::bench::measure("status.json(2k)", 200, || {
            let _ = runtime.status_json();
        });
    }

    /// Two probe sweeps that arrive while the gate is idle must still merge:
    /// the second one waits for the first and skips its own pass.
    ///
    /// The gate used to decide whether to skip from `was_running` sampled
    /// *before* waiting for the mutex. Two callers that both arrived on an idle
    /// runtime therefore both saw `false`, and both ran a full sweep one after
    /// the other. A fast double click (or two Android JNI threads) reproduced
    /// exactly that; the UI's own re-entry guard is only a fast path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn simultaneous_probe_sweeps_are_merged() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        // No enabled group means each sweep has no host to probe, so the test
        // exercises the gate without touching the network.
        runtime
            .config
            .mutate(|config| {
                for group in &mut config.groups {
                    group.enabled = false;
                }
                Ok(())
            })
            .unwrap();

        // Hold the gate so both callers sample the idle epoch/done counters
        // before either can start, which is the double-click window.
        let gate = runtime.sweep_gate.lock().await;
        let (started_tx, mut started_rx) = tokio::sync::mpsc::channel(2);
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let runtime = runtime.clone();
            let started_tx = started_tx.clone();
            tasks.push(tokio::spawn(async move {
                started_tx.send(()).await.unwrap();
                runtime.probe_sweep().await;
            }));
        }
        drop(started_tx);
        started_rx.recv().await.unwrap();
        started_rx.recv().await.unwrap();
        // Both tasks have entered `probe_sweep` and are parked on the gate.
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(gate);

        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(
            runtime.sweep_epoch.load(Ordering::SeqCst),
            1,
            "the second simultaneous sweep must join the first instead of running again"
        );
        assert_eq!(
            runtime.sweep_done.load(Ordering::SeqCst),
            1,
            "the joined sweep must not leave the done counter behind"
        );
    }

    /// A domain whose warm-up failed is retried on a growing interval instead
    /// of on every warm trigger; one success clears the whole backoff.
    #[tokio::test]
    async fn warm_backoff_defers_failing_domains_until_the_interval_passes() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        assert!(runtime.warm_backoff_ready("steamcommunity.com"));

        runtime.note_warm_failure("steamcommunity.com");
        assert!(!runtime.warm_backoff_ready("steamcommunity.com"));

        runtime.note_warm_success("steamcommunity.com");
        assert!(runtime.warm_backoff_ready("steamcommunity.com"));

        // Repeated failures keep growing the consecutive counter, which is
        // what drives the interval in note_warm_failure.
        runtime.note_warm_failure("steamcommunity.com");
        runtime.note_warm_failure("steamcommunity.com");
        let consecutive = runtime
            .warm_backoff
            .lock()
            .get("steamcommunity.com")
            .map(|(count, _)| *count)
            .unwrap();
        assert_eq!(consecutive, 2);
        assert!(!runtime.warm_backoff_ready("steamcommunity.com"));
    }

    /// The real warm_groups run against a walled address: the first trigger
    /// warms it and records the failure, the second trigger defers it instead
    /// of burning another full timeout round on an address that cannot have
    /// recovered within seconds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn warm_groups_defers_domains_that_keep_failing() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .config
            .mutate(|config| {
                config.groups.retain(|group| group.id == "github");
                config.groups.push(GroupConfig {
                    id: "dead".into(),
                    name: "Dead".into(),
                    domains: vec![DomainRule::new("dead.test")],
                    enabled: true,
                    homepage: None,
                    default_route: RoutePolicy::direct(),
                    verify: VerifyMode::Real,
                    hidden: false,
                });
                config.advanced.ip_timeout_ms = 500;
                config.advanced.prewarm_enabled = true;
                Ok(())
            })
            .unwrap();
        // The last-good address is an RFC 5737 documentation address: TCP to
        // it black-holes, so the warm-up can only fail.
        runtime.cache.put_last_good(LastGoodEntry {
            domain: "dead.test".into(),
            ip: "192.0.2.1".parse().unwrap(),
            source: crate::strategy::IpSource::Cache,
            saved_at: crate::util::now(),
            catalog_version: 0,
            mode: None,
        });

        runtime.warm_groups().await;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if runtime
                .warm_backoff
                .lock()
                .get("dead.test")
                .is_some_and(|(count, _)| *count >= 1)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the failed warm-up must enter the backoff table"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let after_first = runtime
            .warm_backoff
            .lock()
            .get("dead.test")
            .map(|(count, _)| *count)
            .unwrap();

        // The second trigger must skip the deferred domain entirely: no new
        // warm attempt means the consecutive counter stays put.
        runtime.warm_groups().await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let after_second = runtime
            .warm_backoff
            .lock()
            .get("dead.test")
            .map(|(count, _)| *count)
            .unwrap();
        assert_eq!(
            after_second, after_first,
            "a deferred domain must not be warmed again while backed off"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn warm_groups_skips_hidden_and_disabled_sites() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .config
            .mutate(|config| {
                config.groups.retain(|group| group.id == "github");
                for (id, hidden, enabled) in [
                    ("visible", false, true),
                    ("hiddenone", true, false),
                    ("offone", false, false),
                ] {
                    config.groups.push(GroupConfig {
                        id: id.into(),
                        name: id.into(),
                        domains: vec![DomainRule::new(format!("{id}.test"))],
                        enabled,
                        homepage: None,
                        default_route: RoutePolicy::direct(),
                        hidden,
                        verify: VerifyMode::Real,
                    });
                }
                config.advanced.ip_timeout_ms = 500;
                config.advanced.prewarm_enabled = true;
                Ok(())
            })
            .unwrap();
        for id in ["visible", "hiddenone", "offone"] {
            runtime.cache.put_last_good(LastGoodEntry {
                domain: format!("{id}.test"),
                ip: "192.0.2.1".parse().unwrap(),
                source: crate::strategy::IpSource::Cache,
                saved_at: crate::util::now(),
                catalog_version: 0,
                mode: None,
            });
        }

        runtime.warm_groups().await;
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if runtime.warm_backoff.lock().contains_key("visible.test") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the enabled site must be warmed, or the test proves nothing"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let tried = runtime.warm_backoff.lock().clone();
        assert!(
            !tried.contains_key("hiddenone.test"),
            "a hidden site must not be warmed after a restart"
        );
        assert!(
            !tried.contains_key("offone.test"),
            "a disabled site must not be warmed after a restart"
        );
    }

    /// Stop must not queue behind a background fetch that ignores the
    /// shutdown signal. The mirror refresh holds its HTTP timeout for ten
    /// seconds against a stalled source, and stop() gives each task two
    /// seconds before detaching it anyway — waiting bought nothing but a
    /// two-second shutdown stall.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_returns_while_a_background_fetch_is_stuck() {
        let dir = tempfile::tempdir().unwrap();
        // A mirror source that accepts the connection and never answers: the
        // first refresh stays in flight until the client's ten-second timeout.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .config
            .mutate(|config| {
                // Off means no port to bind and no OS proxy to touch.
                config.proxy.mode = ProxyMode::Off;
                // Everything else that reaches for the network in the
                // background stays off, so only the mirror fetch can be in
                // flight when stop() runs.
                config.groups.clear();
                config.catalogs.ip.clear();
                config.catalogs.ip_mirrors.clear();
                config.catalogs.doh.clear();
                config.catalogs.doh_mirrors.clear();
                config.advanced.download.mirror_source = format!("http://{stalled}/mirrors.json");
                Ok(())
            })
            .unwrap();
        runtime.start_without_takeover().await.unwrap();
        // The mirror task sleeps 500 ms before its first refresh; by now the
        // fetch is parked on the stalled socket.
        tokio::time::sleep(Duration::from_millis(900)).await;

        let started = Instant::now();
        runtime.stop().await.unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(1500),
            "stop() must not wait for the stuck mirror refresh, took {elapsed:?}"
        );
    }

    /// A background task that ignores the 2s join timeout must be aborted, not
    /// detached. Dropping a `JoinHandle` lets the task keep running and
    /// rewriting status/cache after the runtime has stopped.
    #[tokio::test]
    async fn stop_aborts_a_background_task_that_outlives_the_join_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();

        let ticks = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let task = {
            let ticks = Arc::clone(&ticks);
            tokio::spawn(async move {
                loop {
                    ticks.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
        };
        runtime.tasks.lock().push(task);

        runtime.stop().await.unwrap();

        let after_stop = ticks.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            ticks.load(Ordering::Relaxed),
            after_stop,
            "a timed-out background task must be aborted, not left running"
        );
    }

    /// TUN mode has no HTTP listener, so it starts only the background half.
    /// That half must be joinable on its own and restartable afterwards.
    #[tokio::test]
    async fn background_only_start_stops_and_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .config
            .mutate(|config| {
                config.proxy.mode = ProxyMode::Off;
                config.groups.clear();
                config.catalogs.ip.clear();
                config.catalogs.doh.clear();
                config.advanced.download.mirror_source.clear();
                Ok(())
            })
            .unwrap();

        runtime.start_background();
        assert!(runtime.background_started.load(Ordering::SeqCst));
        assert!(
            !runtime.is_started(),
            "the background half must not claim the listener started"
        );
        assert!(!runtime.tasks.lock().is_empty());

        runtime.stop_background().await;
        assert!(!runtime.background_started.load(Ordering::SeqCst));
        assert!(runtime.tasks.lock().is_empty(), "every task must be joined");
        assert!(runtime.shutdown.read().is_none());

        // Starting again after a stop must spawn a fresh set.
        runtime.start_background();
        assert!(runtime.background_started.load(Ordering::SeqCst));
        assert!(!runtime.tasks.lock().is_empty());
        runtime.stop_background().await;
    }

    /// The relay is opt-in. A default runtime must not open the relay port at
    /// all — this is the guarantee that makes the feature free when unused.
    #[cfg(not(target_os = "android"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_disabled_relay_binds_no_extra_port() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();

        // Pick a free port, then hand it to the relay while leaving it off.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        runtime
            .config()
            .mutate(|config| {
                config.proxy.mode = ProxyMode::Off;
                config.advanced.relay.listen = Some(([127, 0, 0, 1], port).into());
                config.advanced.relay.target = Some("127.0.0.1:7844".to_string());
                // enabled stays false
                Ok(())
            })
            .unwrap();

        runtime.start().await.unwrap();
        assert!(
            runtime.relay.read().is_none(),
            "no relay handle when disabled"
        );
        // Nothing may be listening on the reserved port.
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", port)).is_ok(),
            "the relay port must stay free while the feature is off"
        );

        runtime.stop().await.unwrap();
    }

    /// Enabling the relay opens the port and stopping releases it.
    #[cfg(not(target_os = "android"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_enabled_relay_listens_and_stop_releases_the_port() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();

        // A closed loopback port: the relay resolves its candidate list up
        // front, so give it an explicit address instead of a hostname.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_port = probe.local_addr().unwrap().port();
        drop(probe);
        let listen = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen_port = listen.local_addr().unwrap().port();
        drop(listen);

        runtime
            .config()
            .mutate(|config| {
                config.proxy.mode = ProxyMode::Off;
                config.advanced.relay.enabled = true;
                config.advanced.relay.listen = Some(([127, 0, 0, 1], listen_port).into());
                config.advanced.relay.target = Some(format!("127.0.0.1:{upstream_port}"));
                config.advanced.relay.candidates = vec![std::net::IpAddr::from([127, 0, 0, 1])];
                config.advanced.relay.use_doh = false;
                Ok(())
            })
            .unwrap();

        runtime.start().await.unwrap();
        assert!(runtime.relay.read().is_some(), "the relay must be running");
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", listen_port)).is_err(),
            "the relay must hold its listen port while enabled"
        );

        runtime.stop().await.unwrap();
        assert!(runtime.relay.read().is_none());
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", listen_port)).is_ok(),
            "stop must release the relay port"
        );
    }

    #[test]
    fn pac_watch_only_nudges_when_the_script_changes() {
        let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let mut config = AppConfig::default();
        config.groups.clear();
        let baseline = crate::pac::generate(&config, addr, false);
        config.groups.push(GroupConfig {
            id: "custom".into(),
            name: "Custom".into(),
            domains: vec![DomainRule::new("custom.example")],
            enabled: true,
            homepage: None,
            default_route: RoutePolicy::auto(),
            verify: VerifyMode::Real,
            hidden: false,
        });
        let with_site = crate::pac::generate(&config, addr, false);
        let paused = crate::pac::generate(&config, addr, true);
        assert_ne!(baseline, with_site);
        assert_ne!(with_site, paused);

        let mut watch = PacWatch::default();
        assert!(
            !watch.poll(1, false, || baseline.clone(), || true),
            "the first poll only seeds the baseline"
        );
        assert!(
            !watch.poll(
                2,
                false,
                || baseline.clone(),
                || { panic!("an unchanged script must not check eligibility") }
            ),
            "an edit that leaves the PAC alone must not nudge"
        );
        assert!(
            !watch.poll(
                2,
                false,
                || panic!("an idle tick must not rebuild the PAC"),
                || { panic!("an idle tick must not check eligibility") }
            ),
            "an idle tick must not nudge"
        );
        assert!(
            watch.poll(3, false, || with_site.clone(), || true),
            "adding a site must nudge"
        );
        assert!(
            !watch.poll(3, false, || with_site.clone(), || true),
            "the same script must not nudge twice"
        );
        assert!(
            !watch.poll(3, true, || paused.clone(), || false),
            "a pause without takeover must not nudge"
        );
        assert!(
            !watch.poll(3, false, || with_site.clone(), || false),
            "a resume without takeover must not nudge"
        );
        assert!(
            !watch.poll(
                4,
                false,
                || with_site.clone(),
                || { panic!("an unchanged script must not check eligibility") }
            ),
            "a revision bump with an unchanged script must not nudge"
        );
        assert!(
            watch.poll(5, false, || baseline.clone(), || true),
            "removing a site must nudge"
        );
    }

    #[test]
    fn editing_http1_hosts_reaches_the_pool_without_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        assert!(runtime.upstream.http1_hosts_match("i.pximg.net"));

        runtime
            .set_http1_hosts(vec!["only.example".to_string()])
            .unwrap();

        assert!(runtime.upstream.http1_hosts_match("only.example"));
        assert!(!runtime.upstream.http1_hosts_match("i.pximg.net"));
    }
}

#[cfg(test)]
mod route_change_tests {
    use super::*;
    use crate::config::{DomainRule, GroupConfig, RoutePolicy, VerifyMode};
    use crate::decision::ConnectPlan;
    use crate::strategy::{IpSource, TlsMode};

    fn group(id: &str, domain: &str) -> GroupConfig {
        GroupConfig {
            id: id.into(),
            name: id.into(),
            domains: vec![DomainRule::new(domain)],
            enabled: true,
            default_route: RoutePolicy::direct(),
            ..GroupConfig::default()
        }
    }

    fn plan(domain: &str, group_id: &str) -> Arc<ConnectPlan> {
        plan_with_mode(domain, group_id, TlsMode::Direct, VerifyMode::Real)
    }

    fn plan_with_mode(
        domain: &str,
        group_id: &str,
        mode: TlsMode,
        verify: VerifyMode,
    ) -> Arc<ConnectPlan> {
        Arc::new(ConnectPlan {
            domain: domain.into(),
            group_id: group_id.into(),
            ip: "203.0.113.9".parse().unwrap(),
            port: 443,
            mode,
            sni: (mode == TlsMode::FakeSni).then(|| "fake.example".into()),
            verify,
            ech_config: None,
            ech_source: None,
            tls: true,
            source: IpSource::Doh,
            rule_index: None,
        })
    }

    /// Verification is now a site-level route input. Changing only that field
    /// must retire the remembered fake-SNI plan instead of keeping the old
    /// validated/unvalidated handshake alive.
    #[test]
    fn changing_only_verify_forgets_the_route_it_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        let mut group = group("custom", "custom.example");
        group.default_route = RoutePolicy::sni(vec!["fake.example".into()]);
        runtime.upsert_group(group).unwrap();
        runtime.engine.note_tunnel_success(
            &plan_with_mode(
                "custom.example",
                "custom",
                TlsMode::FakeSni,
                VerifyMode::Real,
            ),
            5,
        );
        assert!(runtime
            .engine
            .cached_plan("custom.example", 443, true)
            .is_some());

        let before = runtime.upstream.retired_generations();
        let mut config = runtime.config.snapshot().as_ref().clone();
        config.group_mut("custom").unwrap().verify = VerifyMode::Off;
        runtime.update_config(config).unwrap();

        assert!(
            runtime.upstream.retired_generations() > before,
            "changing verify must retire the pooled sockets that carry the old route"
        );
        assert!(
            runtime
                .engine
                .cached_plan("custom.example", 443, true)
                .is_none(),
            "changing verify must forget the route it remembered"
        );
    }

    /// Deleting a site is a route change like any other: the plan remembered for
    /// it belongs to a group that no longer exists, and already-open sessions
    /// must not keep using it.
    #[test]
    fn removing_a_group_forgets_the_route_it_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .upsert_group(group("custom", "custom.example"))
            .unwrap();
        runtime
            .engine
            .note_tunnel_success(&plan("custom.example", "custom"), 5);
        assert!(runtime
            .engine
            .cached_plan("custom.example", 443, true)
            .is_some());

        runtime.remove_group("custom").unwrap();
        // Restore the group through the config alone: the lookup can then only
        // fail because the removal itself forgot the plan.
        runtime
            .config
            .upsert_group(group("custom", "custom.example"))
            .unwrap();

        assert!(
            runtime
                .engine
                .cached_plan("custom.example", 443, true)
                .is_none(),
            "removing a group must forget the route it remembered"
        );
    }

    /// Disabling a site is the switch every UI exposes, and it changes the route
    /// of every domain the group owns. Pooled sockets carry the old decision and
    /// the browser keeps that connection open far longer than the idle timeout,
    /// so "off" would otherwise keep intercepting the page already open.
    #[test]
    fn disabling_a_group_forgets_the_route_it_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        let groups = [
            ("custom", "custom.example"),
            ("other", "other.example"),
            ("hidden", "hidden.example"),
        ];
        // Create every group first: `upsert_group` is itself a route change and
        // would forget the plans seeded before it.
        for (id, domain) in groups {
            runtime.upsert_group(group(id, domain)).unwrap();
        }
        for (id, domain) in groups {
            runtime.engine.note_tunnel_success(&plan(domain, id), 5);
            assert!(runtime.engine.cached_plan(domain, 443, true).is_some());
        }

        // The three toggles a UI can flip; hiding implies disabling.
        runtime.set_group_enabled("custom", false).unwrap();
        runtime.set_group_enabled_visible("other", false).unwrap();
        runtime.set_group_hidden("hidden", true).unwrap();
        // Restore them through the config alone: the lookups can then only fail
        // because the toggles themselves forgot the plans.
        runtime.config.set_group_enabled("custom", true).unwrap();
        runtime
            .config
            .set_group_enabled_visible("other", true)
            .unwrap();
        runtime.config.set_group_hidden("hidden", false).unwrap();
        runtime.config.set_group_enabled("hidden", true).unwrap();

        for domain in ["custom.example", "other.example", "hidden.example"] {
            assert!(
                runtime.engine.cached_plan(domain, 443, true).is_none(),
                "toggling a group must forget the route it remembered: {domain}"
            );
        }
    }

    /// Checklist for `HakimiRuntime::on_network_change`: seed each path-scoped
    /// resource, invalidate, and assert it was retired.
    #[test]
    fn a_network_change_retires_every_path_scoped_resource() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        // The plan is only remembered for a group that exists; seeding the
        // group is itself a route change, so it has to happen first.
        runtime
            .upsert_group(group("custom", "custom.example"))
            .unwrap();
        runtime
            .engine
            .note_tunnel_success(&plan("custom.example", "custom"), 5);
        assert!(runtime
            .engine
            .cached_plan("custom.example", 443, true)
            .is_some());
        runtime
            .warm_backoff
            .lock()
            .insert("custom.example".into(), (1, std::time::Instant::now()));
        let generations = runtime.upstream.retired_generations();

        runtime.on_network_change();

        assert!(
            runtime
                .engine
                .cached_plan("custom.example", 443, true)
                .is_none(),
            "a plan remembered on the old path must not survive"
        );
        assert!(
            runtime.warm_backoff.lock().is_empty(),
            "the warm-up backoff describes the old path"
        );
        assert!(
            runtime.upstream.retired_generations() > generations,
            "pooled sockets still point at the old network"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_proxy_start_joins_the_background_tasks() {
        let dir = tempfile::tempdir().unwrap();
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = busy.local_addr().unwrap().port();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .config
            .mutate(|config| {
                config.proxy.mode = ProxyMode::Http;
                config.proxy.bind = "127.0.0.1".parse().unwrap();
                config.proxy.port = port;
                config.proxy.takeover = false;
                config.groups.clear();
                config.catalogs.ip.clear();
                config.catalogs.doh.clear();
                config.advanced.download.mirror_source.clear();
                Ok(())
            })
            .unwrap();

        let result = runtime.start_without_takeover().await;

        assert!(result.is_err(), "the busy port must fail the start");
        assert!(!runtime.is_started());
        assert!(!runtime.background_started.load(Ordering::SeqCst));
        assert!(runtime.tasks.lock().is_empty());
        assert!(runtime.shutdown.read().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_background_flushes_dirty_cache() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .config
            .mutate(|config| {
                config.proxy.mode = ProxyMode::Off;
                config.groups.clear();
                config.catalogs.ip.clear();
                config.catalogs.doh.clear();
                config.advanced.download.mirror_source.clear();
                Ok(())
            })
            .unwrap();
        runtime.cache.put_last_good(crate::cache::LastGoodEntry {
            domain: "flush.test".into(),
            ip: "192.0.2.1".parse().unwrap(),
            source: crate::strategy::IpSource::Cache,
            saved_at: crate::util::now(),
            catalog_version: 0,
            mode: None,
        });

        runtime.start_background();
        runtime.stop_background().await;

        let state = CacheManager::load(runtime.paths.state_file()).unwrap();
        let (_, last_good) = state.route_hints("flush.test", 30);
        assert!(
            last_good.is_some(),
            "stopping the background half must write the dirty route cache"
        );
    }
}
