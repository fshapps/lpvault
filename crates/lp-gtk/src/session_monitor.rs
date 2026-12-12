use futures_util::StreamExt;
use zbus::{Connection, MatchRule, MessageStream};

/// Reason the Linux desktop session signaled an automatic vault lock.
#[derive(Debug, Clone, Copy)]
pub enum SessionLockEvent {
    ScreenLocked,
    SystemSuspending,
}

/// Spawns background D-Bus listeners for:
/// - `org.freedesktop.login1.Manager::PrepareForSleep(true)` on the system bus
/// - `org.gnome.ScreenSaver::ActiveChanged(true)` and `org.freedesktop.ScreenSaver::ActiveChanged(true)`
///   on the session bus
///
/// Fails silently if D-Bus is unavailable (e.g. headless CI or minimal containers).
pub fn spawn_session_monitors(
    rt: &tokio::runtime::Runtime,
    tx: async_channel::Sender<SessionLockEvent>,
) {
    let tx_sleep = tx.clone();
    rt.spawn(async move {
        if let Err(e) = watch_logind_sleep(tx_sleep).await {
            tracing::debug!("logind sleep monitor unavailable: {e}");
        }
    });

    rt.spawn(async move {
        if let Err(e) = watch_screensaver(tx).await {
            tracing::debug!("screensaver D-Bus monitor unavailable: {e}");
        }
    });
}

async fn watch_logind_sleep(tx: async_channel::Sender<SessionLockEvent>) -> zbus::Result<()> {
    let conn = Connection::system().await?;
    let rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.login1.Manager")?
        .member("PrepareForSleep")?
        .build();
    let mut stream = MessageStream::for_match_rule(rule, &conn, None).await?;
    while let Some(msg) = stream.next().await {
        if let Ok(msg) = msg {
            if let Ok(going_to_sleep) = msg.body().deserialize::<bool>() {
                if going_to_sleep {
                    let _ = tx.send(SessionLockEvent::SystemSuspending).await;
                }
            }
        }
    }
    Ok(())
}

async fn watch_screensaver(tx: async_channel::Sender<SessionLockEvent>) -> zbus::Result<()> {
    let conn = Connection::session().await?;
    let rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .member("ActiveChanged")?
        .build();
    let mut stream = MessageStream::for_match_rule(rule, &conn, None).await?;
    while let Some(msg) = stream.next().await {
        if let Ok(msg) = msg {
            let header = msg.header();
            let iface = header
                .interface()
                .map(|i| i.as_str())
                .unwrap_or_default();
            if iface == "org.gnome.ScreenSaver" || iface == "org.freedesktop.ScreenSaver" {
                if let Ok(active) = msg.body().deserialize::<bool>() {
                    if active {
                        let _ = tx.send(SessionLockEvent::ScreenLocked).await;
                    }
                }
            }
        }
    }
    Ok(())
}
