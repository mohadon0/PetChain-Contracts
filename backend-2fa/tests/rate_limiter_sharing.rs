/// Integration tests verifying that `TwoFactorHandlers` accumulates rate-limit
/// failures across multiple calls when a **single shared instance** is used.
///
/// # Why this matters
///
/// `TwoFactorHandlers::new()` creates a fresh `InMemoryRateLimiter` each time.
/// If the handlers struct is constructed per-request (e.g. inside a static
/// method that calls `Self::new()`) every call sees zero prior failures and
/// the rate limiter never fires.  The tests below prove that a shared instance
/// correctly accumulates state and eventually blocks requests.
use backend_2fa::handlers::{
    AuthenticatedUser, EnableTwoFactorRequest, TwoFactorHandlers,
};
use backend_2fa::two_factor::InMemoryStore;
use std::sync::Arc;

fn make_shared_handlers() -> Arc<TwoFactorHandlers> {
    Arc::new(TwoFactorHandlers::with_store(Arc::new(
        InMemoryStore::default(),
    )))
}

fn caller(user_id: &str) -> AuthenticatedUser {
    AuthenticatedUser::new(user_id)
}

fn enroll_req(user_id: &str) -> EnableTwoFactorRequest {
    EnableTwoFactorRequest {
        user_id: user_id.to_string(),
        email: format!("{}@example.com", user_id),
        idempotency_key: None,
    }
}

/// A single shared `TwoFactorHandlers` accumulates enroll-rate-limit hits
/// across repeated calls for the same user.
///
/// The default `InMemoryRateLimiter` uses a simple failure counter.  After
/// enough calls the limiter returns `Blocked` and `enroll()` returns a
/// `RateLimited` error.  If a new handler were created on every call this
/// would never happen.
#[test]
fn test_shared_handler_accumulates_rate_limit_failures() {
    let handlers = make_shared_handlers();
    let user_id = "rate-limit-test-user";
    let c = caller(user_id);

    let mut blocked_at: Option<usize> = None;

    // Hammer enroll up to 200 times; the shared limiter must block well
    // before we exhaust the loop.
    for i in 1..=200 {
        let result = handlers.enroll(&c, enroll_req(user_id));
        match result {
            Err(e) if e.to_string().contains("Too many") || e.to_string().contains("rate") || e.to_string().contains("Rate") => {
                blocked_at = Some(i);
                break;
            }
            // 2FA already enabled after first successful enroll —
            // that's fine, the limiter still counts the attempt.
            Err(_) => {}
            Ok(_) => {}
        }
    }

    assert!(
        blocked_at.is_some(),
        "Shared handler must eventually block repeated enrollment attempts; \
         it never did — this indicates the rate limiter state is not being shared."
    );
}

/// Confirms that each independently-constructed `TwoFactorHandlers` starts
/// with a fresh limiter and never accumulates state across instances.
/// This documents the **wrong** pattern so the contrast with the test above
/// is explicit.
#[test]
fn test_per_request_construction_never_blocks() {
    let user_id = "per-request-user";
    let c = caller(user_id);

    // Simulate 50 requests each creating a fresh handler (the broken pattern).
    // Because each handler owns a fresh InMemoryRateLimiter the counter never
    // carries over and no request is blocked.
    let store = Arc::new(InMemoryStore::default());
    let mut any_blocked = false;

    for _ in 0..50 {
        // Fresh handler on every iteration — mirrors the broken static-method pattern.
        let handlers = TwoFactorHandlers::with_store(store.clone());
        let result = handlers.enroll(&c, enroll_req(user_id));
        if let Err(e) = &result {
            let msg = e.to_string();
            if msg.contains("Too many") || msg.contains("rate") || msg.contains("Rate") {
                any_blocked = true;
                break;
            }
        }
    }

    assert!(
        !any_blocked,
        "Per-request construction should never accumulate failures across \
         independent instances — this test documents the broken pattern."
    );
}

/// Two concurrent threads sharing the *same* `TwoFactorHandlers` instance via
/// `Arc` both see the accumulated failure count — proving the limiter is
/// truly shared and thread-safe.
#[test]
fn test_concurrent_shared_handler_accumulates_failures() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    let handlers = Arc::new(TwoFactorHandlers::with_store(Arc::new(
        InMemoryStore::default(),
    )));

    let blocked = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();

    for t in 0..4 {
        let h = Arc::clone(&handlers);
        let b = Arc::clone(&blocked);
        let user_id = format!("concurrent-user-{}", t);
        handles.push(thread::spawn(move || {
            let c = caller(&user_id);
            for _ in 0..60 {
                let result = h.enroll(&c, enroll_req(&user_id));
                if let Err(e) = &result {
                    let msg = e.to_string();
                    if msg.contains("Too many") || msg.contains("rate") || msg.contains("Rate") {
                        b.store(true, Ordering::Relaxed);
                        return;
                    }
                }
            }
        }));
    }

    for handle in handles {
        handle.join().expect("thread panicked");
    }

    assert!(
        blocked.load(Ordering::Relaxed),
        "At least one thread must have been rate-limited when using a shared handler."
    );
}
