//! Shared state: device store, policy and sessions, attributed to agents.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use arc_core::backend::Endpoint;
use arc_core::error::{Error, Result};
use arc_core::{SessionHandle, SessionManager};
use arc_policy::Capability;
use arc_store::{DeviceStore, DeviceSummary};

/// Who is asking. Comes from `--agent` (stdio) or a bearer token (HTTP).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Agent {
    pub name: String,
}

impl Agent {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

/// State shared by every transport.
#[derive(Clone)]
pub struct App {
    pub sessions: Arc<SessionManager>,
    pub devices: Arc<DeviceStore>,
    pub policy: Arc<arc_policy::Policy>,
    /// Which agent opened which session.
    owners: Arc<Mutex<HashMap<String, Agent>>>,
}

impl App {
    pub fn new(
        sessions: Arc<SessionManager>,
        devices: Arc<DeviceStore>,
        policy: Arc<arc_policy::Policy>,
    ) -> Self {
        Self {
            sessions,
            devices,
            policy,
            owners: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Applies the policy for one request.
    pub fn check(&self, agent: &Agent, device: Option<&str>, capability: Capability) -> Result<()> {
        self.policy
            .check(&agent.name, device, capability)
            .map_err(|denial| Error::AccessDenied {
                agent: agent.name.clone(),
                reason: denial.reason,
            })
    }

    /// Devices the agent may connect to.
    pub fn visible_devices(&self, agent: &Agent) -> Vec<DeviceSummary> {
        let allowed = self
            .policy
            .visible_devices(&agent.name, &self.devices.names());
        self.devices
            .list()
            .into_iter()
            .filter(|device| allowed.contains(&device.name))
            .collect()
    }

    /// Opens a session to a saved device or an ad-hoc endpoint, reusing a live
    /// session to the same target when the agent already has one.
    pub async fn connect(
        &self,
        agent: &Agent,
        device: Option<&str>,
        endpoint: Option<Endpoint>,
    ) -> Result<Arc<SessionHandle>> {
        let endpoint = match (device, endpoint) {
            (Some(name), _) => {
                self.check(agent, Some(name), Capability::Connect)?;
                self.devices
                    .endpoint(name)
                    .map_err(|_| Error::DeviceNotFound(name.to_string()))?
            }
            (None, Some(endpoint)) => {
                // Ad-hoc endpoints bypass the device allowlist, so only agents
                // with unrestricted device access may use them.
                self.check(agent, None, Capability::Connect)?;
                if self.policy.access(&agent.name).devices.is_some() {
                    return Err(Error::AccessDenied {
                        agent: agent.name.clone(),
                        reason:
                            "connect to ad-hoc endpoints; this agent is limited to named devices"
                                .into(),
                    });
                }
                endpoint
            }
            (None, None) => {
                return Err(Error::InvalidArgument(
                    "provide either `device` or `endpoint`".into(),
                ));
            }
        };
        let address = endpoint.address();
        let existing = self.sessions.list().into_iter().find(|summary| {
            summary.endpoint == address
                && summary.state.is_connected()
                && self.owner(&summary.id) == Some(agent.clone())
        });
        if let Some(existing) = existing {
            return self.sessions.get(&existing.id);
        }
        let handle = self.sessions.connect(endpoint).await?;
        self.owners
            .lock()
            .map_err(|_| Error::Backend("session owner lock poisoned".into()))?
            .insert(handle.id.clone(), agent.clone());
        Ok(handle)
    }

    /// A session the agent opened.
    pub fn session(&self, agent: &Agent, id: &str) -> Result<Arc<SessionHandle>> {
        let handle = self.sessions.get(id)?;
        if self.owner(id) != Some(agent.clone()) {
            return Err(Error::AccessDenied {
                agent: agent.name.clone(),
                reason: format!("use session {id}"),
            });
        }
        Ok(handle)
    }

    /// Sessions the agent opened.
    pub fn sessions_of(&self, agent: &Agent) -> Vec<arc_core::SessionSummary> {
        self.sessions
            .list()
            .into_iter()
            .filter(|summary| self.owner(&summary.id) == Some(agent.clone()))
            .collect()
    }

    fn owner(&self, id: &str) -> Option<Agent> {
        self.owners
            .lock()
            .ok()
            .and_then(|owners| owners.get(id).cloned())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use super::*;
    use arc_core::backend::{
        BackendCapabilities, BackendFactory, BackendRegistry, ClipboardOp, DisplayInfo,
        SessionBackend,
    };
    use arc_core::input::InputEvent;
    use arc_core::{Frame, Protocol};
    use async_trait::async_trait;
    use std::time::Duration;

    struct Factory;

    #[async_trait]
    impl BackendFactory for Factory {
        fn protocol(&self) -> Protocol {
            Protocol::Vnc
        }
        async fn create(&self, endpoint: &Endpoint) -> Result<Arc<dyn SessionBackend>> {
            if endpoint.host == "secret" {
                return Err(Error::AuthFailed("no".into()));
            }
            Ok(Arc::new(Fake(endpoint.address())))
        }
    }

    struct Fake(String);

    #[async_trait]
    impl SessionBackend for Fake {
        fn protocol(&self) -> Protocol {
            Protocol::Vnc
        }
        fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities::default()
        }
        fn describe(&self) -> String {
            self.0.clone()
        }
        async fn connect(&self) -> Result<()> {
            Ok(())
        }
        async fn wait_until_closed(&self) {
            std::future::pending::<()>().await;
        }
        fn last_error(&self) -> Option<Error> {
            None
        }
        fn frame(&self) -> Option<Frame> {
            Frame::new(2, 2, 1, Arc::from(vec![0u8; 16])).ok()
        }
        async fn refresh(&self, _: Duration) -> Result<Frame> {
            self.frame()
                .ok_or_else(|| Error::NotConnected("down".into()))
        }
        async fn displays(&self) -> Result<Vec<DisplayInfo>> {
            Ok(Vec::new())
        }
        async fn input(&self, _: &[InputEvent]) -> Result<()> {
            Ok(())
        }
        async fn clipboard(&self, _: ClipboardOp) -> Result<Option<String>> {
            Ok(None)
        }
        async fn disconnect(&self) {}
    }

    fn app(policy: &str) -> App {
        let mut registry = BackendRegistry::new();
        registry.register(Arc::new(Factory), &[]);
        let dir = tempfile::tempdir().unwrap();
        let mut devices = DeviceStore::open(
            dir.path().join("devices.enc"),
            &arc_store::MasterKey::random().unwrap(),
        )
        .unwrap();
        devices
            .upsert(
                arc_store::Device::new("box", Endpoint::new(Protocol::Vnc, "box-host")).unwrap(),
            )
            .unwrap();
        App::new(
            Arc::new(SessionManager::new(Arc::new(registry))),
            Arc::new(devices),
            Arc::new(arc_policy::Policy::from_toml(policy).unwrap()),
        )
    }

    #[tokio::test]
    async fn policy_limits_devices_capabilities_and_session_access() {
        let app = app("[agents.alice]\ndevices = [\"box\"]\ndeny = [\"input\"]\n[agents.bob]\n");
        let alice = Agent::new("alice");
        let bob = Agent::new("bob");
        assert!(matches!(
            app.connect(&alice, Some("other"), None).await,
            Err(Error::AccessDenied { .. })
        ));
        assert!(matches!(
            app.connect(&alice, None, Some(Endpoint::new(Protocol::Vnc, "10.0.0.1")))
                .await,
            Err(Error::AccessDenied { .. })
        ));
        let session = app.connect(&alice, Some("box"), None).await.unwrap();
        assert_eq!(session.summary().endpoint, "box-host:5900");
        // The same agent reuses its live session.
        assert_eq!(
            app.connect(&alice, Some("box"), None).await.unwrap().id,
            session.id
        );
        assert!(matches!(
            app.session(&bob, &session.id),
            Err(Error::AccessDenied { .. })
        ));
        assert!(app.check(&alice, Some("box"), Capability::Input).is_err());
        assert!(
            app.check(&alice, Some("box"), Capability::Screenshot)
                .is_ok()
        );
        assert!(app.check(&bob, Some("anything"), Capability::Input).is_ok());
    }

    #[tokio::test]
    async fn connect_failures_name_the_cause() {
        let app = app("");
        assert!(matches!(
            app.connect(&Agent::new("a"), None, None).await,
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            app.connect(&Agent::new("a"), Some("ghost"), None).await,
            Err(Error::DeviceNotFound(_))
        ));
        // The backend refuses before a session exists, so no session id is reported.
        assert!(matches!(
            app.connect(
                &Agent::new("a"),
                None,
                Some(Endpoint::new(Protocol::Vnc, "secret"))
            )
            .await,
            Err(Error::AuthFailed(_))
        ));
    }
}
