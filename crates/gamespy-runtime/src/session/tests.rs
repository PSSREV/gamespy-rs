use super::*;
#[derive(Clone, Debug, PartialEq, Eq)]
struct User(u32);
impl Account for User {
    fn profile_id(&self) -> u32 {
        self.0
    }
}
struct Counter(std::sync::atomic::AtomicU64);
impl Random for Counter {
    fn fill(&self, bytes: &mut [u8]) {
        let n = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let encoded = n.to_be_bytes();
        for (idx, byte) in bytes.iter_mut().enumerate() {
            *byte = encoded[idx % encoded.len()];
        }
    }
}
fn authority(ttl: Duration) -> TokenAuthority<User, Counter> {
    TokenAuthority::new(Counter(std::sync::atomic::AtomicU64::new(1)), ttl)
}

#[test]
fn auth_token_ttl_constant_is_24_hours_and_issuance_is_unbounded() {
    assert_eq!(AUTH_TOKEN_TTL, Duration::from_secs(86_400));
    let auth = authority(AUTH_TOKEN_TTL);
    let peer = "127.0.0.1".parse().unwrap();
    let mut tokens = Vec::new();
    let mut tickets = Vec::new();
    for id in 1..=20u32 {
        let issued = auth.issue(User(id), 1, 2).unwrap();
        let record = auth.resolve(&issued.auth_token, 1).unwrap();
        let ticket = auth
            .issue_login_ticket_for_preauth(record, peer, &issued.auth_token)
            .unwrap();
        tokens.push(issued);
        tickets.push(ticket);
    }
    assert_eq!(auth.live_tokens(), 20);
    assert_eq!(auth.live_tickets(), 20);
    drop(tickets);
    assert_eq!(auth.live_tickets(), 0);
    assert_eq!(auth.live_tokens(), 20);
}

#[test]
fn ticket_guard_preserves_account_and_peer_scope_until_drop() {
    let auth = authority(Duration::from_secs(30));
    let pair = auth.issue(User(17), 1, 2).unwrap();
    let record = auth.resolve(&pair.auth_token, 1).unwrap();
    let peer = "127.0.0.1".parse().unwrap();
    let ticket = auth
        .issue_login_ticket_for_peer(record.clone(), peer)
        .unwrap();
    let value = ticket.value().to_owned();
    assert_eq!(
        auth.resolve_login_ticket_on_peer(&value, 1, peer)
            .unwrap()
            .account,
        User(17)
    );
    assert_eq!(
        auth.resolve_login_ticket(&value, 2),
        Err(TokenError::WrongTitle)
    );
    assert_eq!(
        auth.resolve_login_ticket_on_peer(&value, 1, "127.0.0.2".parse().unwrap()),
        Err(TokenError::Unknown)
    );
    drop(ticket);
    assert_eq!(
        auth.resolve_login_ticket(&value, 1),
        Err(TokenError::Unknown)
    );
    assert!(auth.active_accounts(1).is_empty());
}

#[test]
fn sliding_token_ttl_refreshes_on_valid_resolve_and_passively_cleans_up_unlocked() {
    let auth = authority(Duration::ZERO);
    let pair = auth.issue(User(1), 1, 2).unwrap();
    assert_eq!(auth.resolve(&pair.auth_token, 1), Err(TokenError::Expired));

    // Valid resolve slides last_used_at; WrongTitle does not.
    let auth = authority(Duration::from_millis(80));
    let active = auth.issue(User(1), 1, 2).unwrap();
    let wrong_title = auth.issue(User(2), 1, 2).unwrap();
    let idle = auth.issue(User(3), 1, 2).unwrap();

    std::thread::sleep(Duration::from_millis(50));
    assert!(auth.resolve(&active.auth_token, 1).is_ok());
    assert_eq!(
        auth.resolve(&wrong_title.auth_token, 2),
        Err(TokenError::WrongTitle)
    );

    std::thread::sleep(Duration::from_millis(50));
    // Active token slid past original 80 ms deadline; idle and wrong_title expired.
    assert!(auth.resolve(&active.auth_token, 1).is_ok());
    assert_eq!(
        auth.resolve(&wrong_title.auth_token, 1),
        Err(TokenError::Unknown)
    );
    assert_eq!(auth.resolve(&idle.auth_token, 1), Err(TokenError::Unknown));
    assert_eq!(auth.live_tokens(), 1);

    // Passive sweep in resolve()/issue()/live_tokens() runs Account::drop unlocked.
    struct ReentrantAccount(Arc<dyn Fn() + Send + Sync>);
    impl Clone for ReentrantAccount {
        fn clone(&self) -> Self {
            (self.0)();
            Self(self.0.clone())
        }
    }
    impl Account for ReentrantAccount {
        fn profile_id(&self) -> u32 {
            (self.0)();
            17
        }
    }
    impl Drop for ReentrantAccount {
        fn drop(&mut self) {
            (self.0)();
        }
    }
    let auth2 = Arc::new(TokenAuthority::<ReentrantAccount, _>::new(
        Counter(std::sync::atomic::AtomicU64::new(1)),
        Duration::from_millis(25),
    ));
    let weak = Arc::downgrade(&auth2);
    let check_unlocked = Arc::new(move || {
        if let Some(auth) = weak.upgrade() {
            assert!(auth.state.try_lock().is_ok());
        }
    });
    let stale = auth2
        .issue(ReentrantAccount(check_unlocked.clone()), 1, 2)
        .unwrap();
    std::thread::sleep(Duration::from_millis(40));
    let fresh = auth2.issue(ReentrantAccount(check_unlocked), 1, 2).unwrap();
    // Stale token was passively swept unlocked during issue().
    assert_eq!(auth2.live_tokens(), 1);
    assert!(matches!(
        auth2.resolve(&stale.auth_token, 1),
        Err(TokenError::Unknown)
    ));
    assert!(auth2.resolve(&fresh.auth_token, 1).is_ok());
}

#[test]
fn close_permanently_invalidates_all_credentials_and_peer_bindings() {
    let auth = authority(Duration::from_secs(30));
    let pair = auth.issue(User(17), 1, 2).unwrap();
    let record = auth.resolve(&pair.auth_token, 1).unwrap();
    let peer = "127.0.0.1".parse().unwrap();
    let ticket = auth
        .issue_login_ticket_for_peer(record.clone(), peer)
        .unwrap();
    assert_eq!(auth.active_profile_on_peer(17, 1, peer), Some(User(17)));
    auth.close();
    auth.close();
    assert!(auth.is_closed());
    assert_eq!(auth.live_tokens(), 0);
    assert_eq!(auth.resolve(&pair.auth_token, 1), Err(TokenError::Closed));
    assert_eq!(
        auth.resolve_login_ticket(ticket.value(), 1),
        Err(TokenError::Closed)
    );
    assert_eq!(
        auth.resolve_login_ticket_on_peer(ticket.value(), 1, peer),
        Err(TokenError::Closed)
    );
    assert!(auth.active_accounts(1).is_empty());
    assert_eq!(auth.active_profile_on_peer(17, 1, peer), None);
    assert_eq!(auth.issue(User(18), 1, 2), Err(TokenError::Closed));
    assert!(matches!(
        auth.issue_login_ticket(record.clone()),
        Err(TokenError::Closed)
    ));
    assert!(matches!(
        auth.issue_login_ticket_for_peer(record, peer),
        Err(TokenError::Closed)
    ));
    drop(ticket);
    assert!(auth.lock().tickets.is_empty());
}

struct PausedRandom {
    entered: std::sync::Barrier,
    resume: std::sync::Barrier,
    first: std::sync::atomic::AtomicBool,
}
impl PausedRandom {
    fn new() -> Self {
        Self {
            entered: std::sync::Barrier::new(2),
            resume: std::sync::Barrier::new(2),
            first: std::sync::atomic::AtomicBool::new(true),
        }
    }
}
impl Random for PausedRandom {
    fn fill(&self, bytes: &mut [u8]) {
        if self.first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.entered.wait();
            self.resume.wait();
        }
        bytes.fill(1);
    }
}

#[test]
fn issuer_paused_before_insertion_cannot_repopulate_closed_authority() {
    let auth = TokenAuthority::new(PausedRandom::new(), Duration::from_secs(30));
    std::thread::scope(|scope| {
        let issuer = scope.spawn(|| auth.issue(User(17), 1, 2));
        auth.random.entered.wait();
        auth.close();
        auth.random.resume.wait();
        assert_eq!(issuer.join().unwrap(), Err(TokenError::Closed));
    });
    assert_eq!(auth.live_tokens(), 0);
}

#[test]
fn peer_ticket_issuance_paused_before_insertion_cannot_repopulate_closed_authority() {
    let auth = TokenAuthority::new(PausedRandom::new(), Duration::from_secs(30));
    std::thread::scope(|scope| {
        let issuer = scope.spawn(|| {
            auth.issue_login_ticket_for_peer(
                TokenRecord {
                    partner_challenge: "challenge".into(),
                    account: User(17),
                    game_id: 1,
                    namespace_id: 2,
                },
                "127.0.0.1".parse().unwrap(),
            )
        });
        auth.random.entered.wait();
        auth.close();
        auth.random.resume.wait();
        assert!(matches!(issuer.join().unwrap(), Err(TokenError::Closed)));
    });
    assert!(auth.lock().tickets.is_empty());
}

#[test]
fn stale_ticket_guard_cannot_remove_reused_key() {
    let auth = authority(Duration::from_secs(30));
    let record = TokenRecord {
        partner_challenge: "challenge".into(),
        account: User(17),
        game_id: 1,
        namespace_id: 2,
    };
    let old = auth.issue_login_ticket(record.clone()).unwrap();
    let value = old.value().to_owned();
    // Simulate a recycled map key while the original guard still exists.
    auth.lock().tickets.insert(
        value.clone(),
        TicketEntry {
            record: Arc::new(record),
            profile_id: 17,
            peer: None,
            auth_token: None,
            identity: Arc::new(TicketState::new(None)),
        },
    );
    drop(old);
    assert_eq!(
        auth.resolve_login_ticket(&value, 1).unwrap().account,
        User(17)
    );
}

#[test]
fn auth_token_collision_does_not_replace_another_account() {
    struct ScriptedRandom(Mutex<std::collections::VecDeque<u8>>);
    impl Random for ScriptedRandom {
        fn fill(&self, bytes: &mut [u8]) {
            bytes.fill(self.0.lock().unwrap().pop_front().unwrap());
        }
    }
    let auth = TokenAuthority::new(
        ScriptedRandom(Mutex::new([1, 2, 1, 3, 4, 5].into())),
        Duration::from_secs(30),
    );
    let first = auth.issue(User(17), 1, 2).unwrap();
    let second = auth.issue(User(18), 1, 2).unwrap();
    assert_ne!(first.auth_token, second.auth_token);
    assert_eq!(
        auth.resolve(&first.auth_token, 1).unwrap().account,
        User(17)
    );
    assert_eq!(
        auth.resolve(&second.auth_token, 1).unwrap().account,
        User(18)
    );
}

#[test]
fn account_callbacks_and_destructors_run_without_the_state_lock() {
    struct ReentrantAccount(Arc<dyn Fn() + Send + Sync>);
    impl Clone for ReentrantAccount {
        fn clone(&self) -> Self {
            (self.0)();
            Self(self.0.clone())
        }
    }
    impl Account for ReentrantAccount {
        fn profile_id(&self) -> u32 {
            (self.0)();
            17
        }
    }
    impl Drop for ReentrantAccount {
        fn drop(&mut self) {
            (self.0)();
        }
    }
    let auth = Arc::new(TokenAuthority::<ReentrantAccount, _>::new(
        Counter(std::sync::atomic::AtomicU64::new(1)),
        Duration::from_secs(30),
    ));
    let weak = Arc::downgrade(&auth);
    let account = ReentrantAccount(Arc::new(move || {
        if let Some(auth) = weak.upgrade() {
            assert!(auth.state.try_lock().is_ok());
        }
    }));
    let issued = auth.issue(account, 1, 2).unwrap();
    let record = auth.resolve(&issued.auth_token, 1).unwrap();
    let peer = "127.0.0.1".parse().unwrap();
    let ticket = auth.issue_login_ticket_for_peer(record, peer).unwrap();
    assert!(auth.active_profile_on_peer(17, 1, peer).is_some());
    assert_eq!(auth.active_accounts(1).len(), 1);
    drop(ticket);
    auth.close();
}

#[test]
fn scope_owner_drop_invalidates_a_retained_authority_and_ticket() {
    let owner = crate::lifecycle::ScopeOwner::new();
    let auth = TokenAuthority::new_scoped(
        Counter(std::sync::atomic::AtomicU64::new(1)),
        Duration::from_secs(30),
        owner.handle(),
    );
    let issued = auth.issue(User(17), 1, 2).unwrap();
    let ticket = auth
        .issue_login_ticket(auth.resolve(&issued.auth_token, 1).unwrap())
        .unwrap();
    drop(owner);
    assert_eq!(auth.resolve(&issued.auth_token, 1), Err(TokenError::Closed));
    assert_eq!(
        auth.resolve_login_ticket(ticket.value(), 1),
        Err(TokenError::Closed)
    );
    assert_eq!(auth.issue(User(18), 1, 2), Err(TokenError::Closed));
    assert!(auth.active_accounts(1).is_empty());
    assert_eq!(auth.live_tokens(), 0);
    drop(ticket);
}

#[test]
fn scoped_issuer_paused_before_insertion_cannot_publish_after_owner_drop() {
    let owner = crate::lifecycle::ScopeOwner::new();
    let auth =
        TokenAuthority::new_scoped(PausedRandom::new(), Duration::from_secs(30), owner.handle());
    std::thread::scope(|scope| {
        let issuer = scope.spawn(|| auth.issue(User(17), 1, 2));
        auth.random.entered.wait();
        drop(owner);
        auth.random.resume.wait();
        assert_eq!(issuer.join().unwrap(), Err(TokenError::Closed));
    });
    assert_eq!(auth.live_tokens(), 0);
}

#[test]
fn detached_ticket_survives_drop_slides_until_hard_cap_and_expires_without_authority_touch() {
    let auth = authority(Duration::from_secs(30));
    let pair = auth.issue(User(17), 1, 2).unwrap();
    let record = auth.resolve(&pair.auth_token, 1).unwrap();
    let peer = "127.0.0.1".parse().unwrap();
    let (ticket, _) = auth
        .issue_login_ticket_for_peer(record.clone(), peer)
        .unwrap()
        .deliver();
    let value = ticket.value().to_owned();
    let liveness = ticket.liveness();
    let policy =
        DetachedPolicy::with_max_lifetime(Duration::from_millis(80), Duration::from_millis(160))
            .unwrap();
    assert!(ticket.finish_with_policy(SessionEndReason::Logout, Some(policy)));

    assert!(liveness.active());
    assert_eq!(auth.live_tickets(), 1);
    assert_eq!(auth.active_profile_on_peer(17, 1, peer), Some(User(17)));

    // Slide the idle window past the initial 80ms via authenticated lookups.
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        auth.resolve_login_ticket_on_peer(&value, 1, peer)
            .unwrap()
            .account,
        User(17)
    );
    std::thread::sleep(Duration::from_millis(50));
    assert!(liveness.refresh());
    assert!(liveness.active());

    // Wait past the 160ms hard deadline without touching TokenAuthority:
    // TicketLiveness::active() must report false on its own.
    std::thread::sleep(Duration::from_millis(90));
    assert!(!liveness.active());
    assert!(!liveness.refresh());
    assert_eq!(
        auth.resolve_login_ticket_on_peer(&value, 1, peer),
        Err(TokenError::Expired)
    );
    assert_eq!(auth.live_tickets(), 0);

    let replacement = auth.issue_login_ticket_for_peer(record, peer).unwrap();
    assert_eq!(auth.live_tickets(), 1);
    drop(replacement);
}

#[test]
fn detached_ticket_revokes_immediately_on_close_or_scope_drop_and_prunes_unlocked() {
    let owner = crate::lifecycle::ScopeOwner::new();
    let auth = TokenAuthority::new_scoped(
        Counter(std::sync::atomic::AtomicU64::new(1)),
        Duration::from_secs(30),
        owner.handle(),
    );
    let record = TokenRecord {
        partner_challenge: "c".into(),
        account: User(17),
        game_id: 1,
        namespace_id: 2,
    };
    let peer = "127.0.0.1".parse().unwrap();
    let (ticket, _) = auth
        .issue_login_ticket_for_peer(record.clone(), peer)
        .unwrap()
        .deliver();
    let value = ticket.value().to_owned();
    let liveness = ticket.liveness();
    assert!(ticket.finish_with_policy(
        SessionEndReason::Logout,
        DetachedPolicy::sliding(Duration::from_secs(60)),
    ));
    assert!(liveness.active());

    // Dropping ScopeOwner immediately invalidates TicketLiveness without calling close().
    drop(owner);
    assert!(!liveness.active());
    assert!(!liveness.refresh());
    assert_eq!(
        auth.resolve_login_ticket_on_peer(&value, 1, peer),
        Err(TokenError::Closed)
    );

    // Explicit close() also purges detached entries immediately.
    let auth2 = authority(Duration::from_secs(30));
    let (ticket2, _) = auth2
        .issue_login_ticket_for_peer(record, peer)
        .unwrap()
        .deliver();
    let liveness2 = ticket2.liveness();
    assert!(ticket2.finish_with_policy(
        SessionEndReason::Logout,
        DetachedPolicy::sliding(Duration::from_secs(60)),
    ));
    assert!(liveness2.active());
    auth2.close();
    assert!(!liveness2.active());
    assert_eq!(auth2.live_tickets(), 0);

    // Lazy pruning of expired detached entries runs Account::drop outside the state lock.
    struct ReentrantAccount(Arc<dyn Fn() + Send + Sync>);
    impl Clone for ReentrantAccount {
        fn clone(&self) -> Self {
            (self.0)();
            Self(self.0.clone())
        }
    }
    impl Account for ReentrantAccount {
        fn profile_id(&self) -> u32 {
            (self.0)();
            17
        }
    }
    impl Drop for ReentrantAccount {
        fn drop(&mut self) {
            (self.0)();
        }
    }
    let auth3 = Arc::new(TokenAuthority::<ReentrantAccount, _>::new(
        Counter(std::sync::atomic::AtomicU64::new(1)),
        Duration::from_secs(30),
    ));
    let weak = Arc::downgrade(&auth3);
    let account = ReentrantAccount(Arc::new(move || {
        if let Some(auth) = weak.upgrade() {
            assert!(auth.state.try_lock().is_ok());
        }
    }));
    let (ticket3, _) = auth3
        .issue_login_ticket_for_peer(
            TokenRecord {
                partner_challenge: "c".into(),
                account,
                game_id: 1,
                namespace_id: 2,
            },
            peer,
        )
        .unwrap()
        .deliver();
    let ticket3_value = ticket3.value().to_owned();
    assert!(ticket3.finish_with_policy(
        SessionEndReason::Logout,
        DetachedPolicy::with_max_lifetime(Duration::from_millis(10), Duration::from_millis(10)),
    ));
    std::thread::sleep(Duration::from_millis(25));
    assert!(matches!(
        auth3.resolve_login_ticket_on_peer(&ticket3_value, 1, peer),
        Err(TokenError::Expired)
    ));
}

#[test]
fn detached_refresh_is_monotonic_and_saturates_extreme_durations() {
    let base = Instant::now();
    let state = TicketState::new(None);
    state.detach(
        DetachedPolicy {
            idle_ttl: Duration::from_secs(10),
            max_lifetime: Duration::from_secs(60),
        },
        base,
    );
    assert!(state.refresh(base + Duration::from_secs(5)));
    let after_later = state.detached.lock().unwrap().unwrap().expires_at;
    // A preempted refresh carrying an older timestamp must not move expires_at backwards.
    assert!(state.refresh(base + Duration::from_secs(1)));
    assert_eq!(
        state.detached.lock().unwrap().unwrap().expires_at,
        after_later
    );

    // Extreme durations must not panic inside Drop / detach.
    let extreme = TicketState::new(None);
    extreme.detach(
        DetachedPolicy {
            idle_ttl: Duration::MAX,
            max_lifetime: Duration::MAX,
        },
        base,
    );
    assert!(!extreme.is_expired(base));

    // TokenAuthority::revoke removes a token immediately.
    let auth = authority(Duration::from_secs(300));
    let issued = auth.issue(User(1), 1, 2).unwrap();
    assert_eq!(auth.live_tokens(), 1);
    auth.revoke(&issued.auth_token);
    assert_eq!(auth.live_tokens(), 0);
    assert_eq!(
        auth.resolve(&issued.auth_token, 1),
        Err(TokenError::Unknown)
    );
    assert!(auth.issue(User(2), 1, 2).is_ok());
}

#[test]
fn auth_token_survives_gp_logout_timeout_and_peer_close_until_superseded_by_new_token() {
    let auth = authority(Duration::from_secs(300));
    let peer1: IpAddr = "127.0.0.1".parse().unwrap();
    let peer2: IpAddr = "127.0.0.2".parse().unwrap();

    let pair1 = auth.issue(User(17), 1, 2).unwrap();
    let record1 = auth.resolve(&pair1.auth_token, 1).unwrap();
    let pair_other_title = auth.issue(User(17), 2, 2).unwrap();
    let record_other_title = auth.resolve(&pair_other_title.auth_token, 2).unwrap();

    let (ticket_other_title, other_title_report) = auth
        .issue_login_ticket_for_preauth(record_other_title, peer1, &pair_other_title.auth_token)
        .unwrap()
        .deliver();
    assert_eq!(other_title_report.superseded_count, 0);
    assert!(other_title_report.superseded_auth_tokens.is_empty());

    // Logout, IdleTimeout, and PeerClosed all preserve auth_token for subsequent GP re-login.
    for reason in [
        SessionEndReason::Logout,
        SessionEndReason::IdleTimeout,
        SessionEndReason::PeerClosed,
    ] {
        let (ticket, _) = auth
            .issue_login_ticket_for_preauth(record1.clone(), peer1, &pair1.auth_token)
            .unwrap()
            .deliver();
        ticket.finish(reason);
        assert!(
            auth.resolve(&pair1.auth_token, 1).is_ok(),
            "auth_token must survive {reason:?}"
        );
        assert!(auth.active_accounts(1).is_empty());
    }

    // Undelivered draft dropped before delivery must not supersede active ticket1 or revoke pair1.
    let (ticket1, _) = auth
        .issue_login_ticket_for_preauth(record1.clone(), peer1, &pair1.auth_token)
        .unwrap()
        .deliver();
    let ticket1_val = ticket1.value().to_owned();
    let ticket1_live = ticket1.liveness();
    let ticket1_superseded = ticket1.superseded();
    let draft = auth
        .issue_login_ticket_for_preauth(record1.clone(), peer1, &pair1.auth_token)
        .unwrap();
    assert_eq!(auth.active_accounts(1).len(), 1);
    drop(draft);
    assert!(ticket1_live.active());
    assert!(!ticket1_superseded.is_stopped());
    assert!(auth.resolve(&pair1.auth_token, 1).is_ok());

    // Same-auth_token reconnect supersedes ticket1 while keeping pair1.auth_token alive.
    let (ticket2, report2) = auth
        .issue_login_ticket_for_preauth(record1, peer1, &pair1.auth_token)
        .unwrap()
        .deliver();
    assert_eq!(report2.superseded_count, 1);
    assert!(report2.superseded_auth_tokens.is_empty());
    assert!(!ticket1_live.active());
    assert!(ticket1_superseded.is_stopped());
    assert!(ticket1.is_superseded());
    assert_eq!(
        auth.resolve_login_ticket(&ticket1_val, 1),
        Err(TokenError::Unknown)
    );
    assert!(auth.resolve(&pair1.auth_token, 1).is_ok());
    assert!(ticket_other_title.liveness().active());
    assert!(!ticket_other_title.is_superseded());
    drop(ticket1);
    assert!(ticket2.liveness().active());

    // Detach ticket2, then supersede it with a brand-new auth_token from peer2.
    let ticket2_live = ticket2.liveness();
    assert!(ticket2.finish_with_policy(
        SessionEndReason::Logout,
        DetachedPolicy::sliding(Duration::from_secs(60)),
    ));
    assert!(ticket2_live.active());

    let pair2 = auth.issue(User(17), 1, 2).unwrap();
    let record2 = auth.resolve(&pair2.auth_token, 1).unwrap();
    let (ticket3, report3) = auth
        .issue_login_ticket_for_preauth(record2, peer2, &pair2.auth_token)
        .unwrap()
        .deliver();
    assert_eq!(report3.superseded_count, 1);
    assert_eq!(
        report3.superseded_auth_tokens,
        vec![pair1.auth_token.clone()]
    );
    assert!(!ticket2_live.active());
    // Old token pair1 was revoked because pair2 != pair1.
    assert_eq!(auth.resolve(&pair1.auth_token, 1), Err(TokenError::Unknown));
    assert_eq!(auth.active_profile_on_peer(17, 1, peer1), None);
    assert_eq!(auth.active_profile_on_peer(17, 1, peer2), Some(User(17)));

    // Finishing a delivered non-detached ticket preserves pair2 for future GP reconnects!
    ticket3.finish(SessionEndReason::Logout);
    let history = auth.profile_history(1, 17).unwrap();
    assert!(history.last_logout_at.is_some());
    assert_eq!(history.last_end_reason, Some(SessionEndReason::Logout));
    assert!(auth.resolve(&pair2.auth_token, 1).is_ok());
    assert!(auth.active_accounts(1).is_empty());

    // Logging in later with a brand-new token (pair3) purges pair2 even after GP logout.
    let pair3 = auth.issue(User(17), 1, 2).unwrap();
    let record3 = auth.resolve(&pair3.auth_token, 1).unwrap();
    let (ticket4, report4) = auth
        .issue_login_ticket_for_preauth(record3, peer2, &pair3.auth_token)
        .unwrap()
        .deliver();
    assert_eq!(
        report4.superseded_auth_tokens,
        vec![pair2.auth_token.clone()]
    );
    assert_eq!(auth.resolve(&pair2.auth_token, 1), Err(TokenError::Unknown));
    assert!(auth.resolve(&pair3.auth_token, 1).is_ok());
    assert!(auth.resolve(&pair_other_title.auth_token, 2).is_ok());
    drop((ticket4, ticket_other_title));
}

#[test]
fn session_metrics_and_last_activity_anchored_detachment() {
    let auth = authority(Duration::from_secs(300));
    let peer: IpAddr = "127.0.0.1".parse().unwrap();
    let rec = TokenRecord {
        partner_challenge: "c".into(),
        account: User(17),
        game_id: 1,
        namespace_id: 2,
    };

    // Case 1: Idle timeout with no recent activity whose last_activity + idle_ttl <= now
    // revokes immediately rather than granting a fresh grace window.
    let (silent, _) = auth
        .issue_login_ticket_for_peer(rec.clone(), peer)
        .unwrap()
        .deliver();
    let silent_live = silent.liveness();
    let m0 = silent.metrics();
    assert!(m0.delivered_at.is_some());
    assert_eq!(m0.gp_frames, 0);
    assert_eq!(m0.auth_refreshes, 0);
    std::thread::sleep(Duration::from_millis(45));
    assert!(!silent.finish_with_policy(
        SessionEndReason::IdleTimeout,
        DetachedPolicy::with_max_lifetime(Duration::from_millis(25), Duration::from_millis(100)),
    ));
    assert!(!silent_live.active());
    assert_eq!(auth.live_tickets(), 0);

    // Case 2: Recent GP or verified auth activity keeps last_activity_at fresh, so
    // last-activity-anchored detachment stays alive for the remaining idle window.
    let (active, _) = auth
        .issue_login_ticket_for_peer(rec.clone(), peer)
        .unwrap()
        .deliver();
    let active_val = active.value().to_owned();
    let active_live = active.liveness();
    std::thread::sleep(Duration::from_millis(35));
    active.record_gp_activity();
    assert!(
        auth.resolve_login_ticket_on_peer(&active_val, 1, peer)
            .is_ok()
    );
    assert!(active_live.refresh());
    let metrics = active.metrics();
    assert_eq!(metrics.gp_frames, 1);
    assert_eq!(metrics.auth_refreshes, 2);
    assert!(active.finish_with_policy(
        SessionEndReason::IdleTimeout,
        DetachedPolicy::with_max_lifetime(Duration::from_millis(90), Duration::from_millis(180)),
    ));
    assert!(active_live.active());
    assert_eq!(auth.live_tickets(), 1);
    std::thread::sleep(Duration::from_millis(110));
    assert!(!active_live.active());

    // Case 3: Abnormal endings (Revoked) and unconsumed drops fail closed and never detach.
    let (revoked, _) = auth
        .issue_login_ticket_for_peer(rec.clone(), peer)
        .unwrap()
        .deliver();
    let revoked_live = revoked.liveness();
    assert!(!revoked.finish_with_policy(
        SessionEndReason::Revoked,
        DetachedPolicy::sliding(Duration::from_secs(60)),
    ));
    assert!(!revoked_live.active());
    assert_eq!(auth.live_tickets(), 0);
    assert_eq!(
        auth.profile_history(1, 17).unwrap().last_end_reason,
        Some(SessionEndReason::Revoked)
    );

    // Dropping a DeliveredTicket without calling finish also fails closed as Revoked
    // and does not slide auth_token TTL.
    let short_auth = authority(Duration::from_millis(100));
    let pair = short_auth.issue(User(17), 1, 2).unwrap();
    let preauth_rec = short_auth.resolve(&pair.auth_token, 1).unwrap();
    let (dropped, _) = short_auth
        .issue_login_ticket_for_preauth(preauth_rec, peer, &pair.auth_token)
        .unwrap()
        .deliver();
    let dropped_live = dropped.liveness();
    std::thread::sleep(Duration::from_millis(60));
    drop(dropped);
    assert!(!dropped_live.active());
    assert_eq!(short_auth.live_tickets(), 0);
    assert_eq!(
        short_auth.profile_history(1, 17).unwrap().last_end_reason,
        Some(SessionEndReason::Revoked)
    );
    // If drop had slid auth_token TTL at 60ms, it would survive another 60ms (until 160ms).
    // Because Revoked must NOT slide auth_token TTL, it expires at ~100ms total.
    std::thread::sleep(Duration::from_millis(60));
    assert_eq!(
        short_auth.resolve(&pair.auth_token, 1),
        Err(TokenError::Expired)
    );
}
