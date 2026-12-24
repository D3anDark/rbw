use anyhow::Context as _;
use sha2::Digest as _;
use zeroize::Zeroize as _;

pub async fn register(
    sock: &mut crate::sock::Sock,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    let db = load_db().await.unwrap_or_else(|_| rbw::db::Db::new());

    if db.needs_login() {
        let url_str = config_base_url().await?;
        let url = reqwest::Url::parse(&url_str)
            .context("failed to parse base url")?;
        let Some(host) = url.host_str() else {
            return Err(anyhow::anyhow!(
                "couldn't find host in rbw base url {url_str}"
            ));
        };

        let email = config_email().await?;

        let mut err_msg = None;
        for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                None
            };
            let client_id = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "API key client__id",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
            )
            .await
            .context("failed to read client_id from pinentry")?;
            let client_secret = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "API key client__secret",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
            )
            .await
            .context("failed to read client_secret from pinentry")?;
            let apikey = rbw::locked::ApiKey::new(client_id, client_secret);
            match rbw::actions::register(&email, apikey.clone()).await {
                Ok(()) => {
                    break;
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to log in to bitwarden instance");
                    }
                    err_msg = Some(message);
                }
                Err(e) => {
                    return Err(e)
                        .context("failed to log in to bitwarden instance")
                }
            }
        }
    }

    respond_ack(sock).await?;

    Ok(())
}

pub async fn login(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    let db = load_db().await.unwrap_or_else(|_| rbw::db::Db::new());

    if db.needs_login() {
        let url_str = config_base_url().await?;
        let url = reqwest::Url::parse(&url_str)
            .context("failed to parse base url")?;
        let Some(host) = url.host_str() else {
            return Err(anyhow::anyhow!(
                "couldn't find host in rbw base url {url_str}"
            ));
        };

        let email = config_email().await?;

        let mut err_msg = None;
        'attempts: for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                None
            };
            let password = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "Master Password",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                true,
            )
            .await
            .context("failed to read password from pinentry")?;
            match rbw::actions::login(&email, password.clone(), None, None)
                .await
            {
                Ok((
                    access_token,
                    refresh_token,
                    kdf,
                    iterations,
                    memory,
                    parallelism,
                    protected_key,
                )) => {
                    login_success(
                        state.clone(),
                        access_token,
                        refresh_token,
                        kdf,
                        iterations,
                        memory,
                        parallelism,
                        protected_key,
                        password,
                        db,
                        email,
                    )
                    .await?;
                    break 'attempts;
                }
                Err(rbw::error::Error::TwoFactorRequired {
                    providers,
                    sso_email_2fa_session_token,
                }) => {
                    let supported_types = vec![
                        rbw::api::TwoFactorProviderType::Authenticator,
                        rbw::api::TwoFactorProviderType::Yubikey,
                        rbw::api::TwoFactorProviderType::Email,
                    ];

                    for provider in supported_types {
                        if providers.contains(&provider) {
                            if provider
                                == rbw::api::TwoFactorProviderType::Email
                            {
                                if let Some(sso_email_2fa_session_token) =
                                    sso_email_2fa_session_token
                                {
                                    rbw::actions::send_two_factor_email(
                                        &email,
                                        &sso_email_2fa_session_token,
                                    )
                                    .await?;
                                }
                            }
                            let (
                                access_token,
                                refresh_token,
                                kdf,
                                iterations,
                                memory,
                                parallelism,
                                protected_key,
                            ) = two_factor(
                                environment,
                                &email,
                                password.clone(),
                                provider,
                            )
                            .await?;
                            login_success(
                                state.clone(),
                                access_token,
                                refresh_token,
                                kdf,
                                iterations,
                                memory,
                                parallelism,
                                protected_key,
                                password,
                                db,
                                email,
                            )
                            .await?;
                            break 'attempts;
                        }
                    }
                    return Err(anyhow::anyhow!(
                        "unsupported two factor methods: {providers:?}"
                    ));
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to log in to bitwarden instance");
                    }
                    err_msg = Some(message);
                }
                Err(e) => {
                    return Err(e)
                        .context("failed to log in to bitwarden instance")
                }
            }
        }
    }

    respond_ack(sock).await?;

    Ok(())
}

async fn two_factor(
    environment: &rbw::protocol::Environment,
    email: &str,
    password: rbw::locked::Password,
    provider: rbw::api::TwoFactorProviderType,
) -> anyhow::Result<(
    String,
    String,
    rbw::api::KdfType,
    u32,
    Option<u32>,
    Option<u32>,
    String,
)> {
    let mut err_msg = None;
    for i in 1_u8..=3 {
        let err = if i > 1 {
            // this unwrap is safe because we only ever continue the loop if
            // we have set err_msg
            Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
        } else {
            None
        };
        let code = rbw::pinentry::getpin(
            &config_pinentry().await?,
            provider.header(),
            provider.message(),
            err.as_deref(),
            environment,
            provider.grab(),
        )
        .await
        .context("failed to read code from pinentry")?;
        let code = std::str::from_utf8(code.password())
            .context("code was not valid utf8")?;
        match rbw::actions::login(
            email,
            password.clone(),
            Some(code),
            Some(provider),
        )
        .await
        {
            Ok((
                access_token,
                refresh_token,
                kdf,
                iterations,
                memory,
                parallelism,
                protected_key,
            )) => {
                return Ok((
                    access_token,
                    refresh_token,
                    kdf,
                    iterations,
                    memory,
                    parallelism,
                    protected_key,
                ))
            }
            Err(rbw::error::Error::IncorrectPassword { message }) => {
                if i == 3 {
                    return Err(rbw::error::Error::IncorrectPassword {
                        message,
                    })
                    .context("failed to log in to bitwarden instance");
                }
                err_msg = Some(message);
            }
            // can get this if the user passes an empty string
            Err(rbw::error::Error::TwoFactorRequired { .. }) => {
                let message = "TOTP code is not a number".to_string();
                if i == 3 {
                    return Err(rbw::error::Error::IncorrectPassword {
                        message,
                    })
                    .context("failed to log in to bitwarden instance");
                }
                err_msg = Some(message);
            }
            Err(e) => {
                return Err(e)
                    .context("failed to log in to bitwarden instance")
            }
        }
    }

    unreachable!()
}

async fn login_success(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    access_token: String,
    refresh_token: String,
    kdf: rbw::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
    protected_key: String,
    password: rbw::locked::Password,
    mut db: rbw::db::Db,
    email: String,
) -> anyhow::Result<()> {
    db.access_token = Some(access_token.clone());
    db.refresh_token = Some(refresh_token.clone());
    db.kdf = Some(kdf);
    db.iterations = Some(iterations);
    db.memory = memory;
    db.parallelism = parallelism;
    db.protected_key = Some(protected_key.clone());
    save_db(&db).await?;

    sync(None, state.clone()).await?;
    let db = load_db().await?;

    let Some(protected_private_key) = db.protected_private_key else {
        return Err(anyhow::anyhow!(
            "failed to find protected private key in db"
        ));
    };

    let res = rbw::actions::unlock(
        &email,
        &password,
        kdf,
        iterations,
        memory,
        parallelism,
        &protected_key,
        &protected_private_key,
        &db.protected_org_keys,
    );

    match res {
        Ok((keys, org_keys)) => {
            remember_or_forget_key(&keys);
            unlock_success(state, keys, org_keys, &db.entries).await?;
        }
        Err(e) => return Err(e).context("failed to unlock database"),
    }

    Ok(())
}

async fn unlock_state(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    if state.lock().await.needs_unlock()
        && !unlock_remembered(state.clone()).await
    {
        let db = load_db().await?;

        let Some(kdf) = db.kdf else {
            return Err(anyhow::anyhow!("failed to find kdf type in db"));
        };

        let Some(iterations) = db.iterations else {
            return Err(anyhow::anyhow!(
                "failed to find number of iterations in db"
            ));
        };

        let memory = db.memory;
        let parallelism = db.parallelism;

        let Some(protected_key) = db.protected_key else {
            return Err(anyhow::anyhow!(
                "failed to find protected key in db"
            ));
        };
        let Some(protected_private_key) = db.protected_private_key else {
            return Err(anyhow::anyhow!(
                "failed to find protected private key in db"
            ));
        };

        let email = config_email().await?;

        let mut err_msg = None;
        for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                None
            };
            let password = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "Master Password",
                &format!(
                    "Unlock the local database for '{}'",
                    rbw::dirs::profile()
                ),
                err.as_deref(),
                environment,
                true,
            )
            .await
            .context("failed to read password from pinentry")?;
            match rbw::actions::unlock(
                &email,
                &password,
                kdf,
                iterations,
                memory,
                parallelism,
                &protected_key,
                &protected_private_key,
                &db.protected_org_keys,
            ) {
                Ok((keys, org_keys)) => {
                    remember_or_forget_key(&keys);
                    unlock_success(state, keys, org_keys, &db.entries)
                        .await?;
                    break;
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to unlock database");
                    }
                    err_msg = Some(message);
                }
                Err(e) => return Err(e).context("failed to unlock database"),
            }
        }
    }

    Ok(())
}

pub async fn unlock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    unlock_state(state, environment).await?;

    respond_ack(sock).await?;

    Ok(())
}

async fn unlock_success(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    keys: rbw::locked::Keys,
    org_keys: std::collections::HashMap<String, rbw::locked::Keys>,
    entries: &[rbw::db::Entry],
) -> anyhow::Result<()> {
    let mut state = state.lock().await;
    // after a sync this is already set, from newer entries
    if !state.master_password_reprompt_initialized() {
        state.set_master_password_reprompt(entries);
    }
    state.priv_key = Some(keys);
    state.org_keys = Some(org_keys);
    // here, because a client that is gone fails before its request sets it
    state.set_timeout();
    Ok(())
}

pub async fn lock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    state.lock().await.clear();
    // locking by hand means the password is needed again, even after the
    // agent restarts
    forget_key().await;

    respond_ack(sock).await?;

    Ok(())
}

pub async fn check_lock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    if state.lock().await.needs_unlock()
        && !unlock_remembered(state.clone()).await
    {
        return Err(anyhow::anyhow!("agent is locked"));
    }

    respond_ack(sock).await?;

    Ok(())
}

// a request that hangs on a dead connection, for example after a suspend,
// would otherwise hold the sync lock forever
const SYNC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

// one sync at a time, so two downloads of the vault never race to save it
static SYNC_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
// a background sync is already waiting for the lock and will pick up
// whatever changed after it was requested
static SYNC_PENDING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

// coalesces bursts of change notifications (moving 50 entries sends 50) into
// at most one running and one queued sync
#[allow(clippy::await_holding_invalid_type)] // SYNC_LOCK, not the state
pub fn request_sync(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) {
    if SYNC_PENDING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    tokio::spawn(async move {
        let _guard = SYNC_LOCK.lock().await;
        SYNC_PENDING.store(false, std::sync::atomic::Ordering::SeqCst);
        // this could fail if we aren't logged in, but we don't care about that
        match tokio::time::timeout(SYNC_TIMEOUT, sync_locked(None, state))
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!("failed to sync: {e:#}"),
            Err(_) => eprintln!("sync timed out"),
        }
    });
}

#[allow(clippy::await_holding_invalid_type)] // SYNC_LOCK, not the state
pub async fn sync(
    sock: Option<&mut crate::sock::Sock>,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let _guard = SYNC_LOCK.lock().await;
    tokio::time::timeout(SYNC_TIMEOUT, sync_locked(sock, state))
        .await
        .map_err(|_| anyhow::anyhow!("sync timed out"))?
}

async fn sync_locked(
    sock: Option<&mut crate::sock::Sock>,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let mut db = load_db().await?;

    let access_token = if let Some(access_token) = &db.access_token {
        access_token.clone()
    } else {
        return Err(anyhow::anyhow!("failed to find access token in db"));
    };
    let refresh_token = if let Some(refresh_token) = &db.refresh_token {
        refresh_token.clone()
    } else {
        return Err(anyhow::anyhow!("failed to find refresh token in db"));
    };
    let (
        access_token,
        (protected_key, protected_private_key, protected_org_keys, entries),
    ) = rbw::actions::sync(&access_token, &refresh_token)
        .await
        .context("failed to sync database from server")?;
    state.lock().await.set_master_password_reprompt(&entries);
    if let Some(access_token) = access_token {
        db.access_token = Some(access_token);
    }
    db.protected_key = Some(protected_key);
    db.protected_private_key = Some(protected_private_key);
    db.protected_org_keys = protected_org_keys;
    db.entries = entries;
    save_db(&db).await?;

    if let Err(e) = subscribe_to_notifications(state.clone()).await {
        eprintln!("failed to subscribe to notifications: {e}");
    }

    if let Some(sock) = sock {
        respond_ack(sock).await?;
    }

    Ok(())
}

async fn decrypt_cipher(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    last_entry_key: &mut Option<(String, rbw::locked::Keys)>,
) -> anyhow::Result<String> {
    let mut sha256 = sha2::Sha256::new();
    sha256.update(cipherstring);
    let master_password_reprompt: [u8; 32] = sha256.finalize().into();
    let needs_reprompt = {
        let state = state.lock().await;
        // a locked agent fails here: an unlock right after this check must
        // not let a protected entry through without the prompt
        state
            .key(org_id)
            .context("failed to find decryption keys in in-memory state")?;
        state
            .master_password_reprompt
            .contains(&master_password_reprompt)
    };
    if needs_reprompt {
        let db = load_db().await?;

        let Some(kdf) = db.kdf else {
            return Err(anyhow::anyhow!("failed to find kdf type in db"));
        };

        let Some(iterations) = db.iterations else {
            return Err(anyhow::anyhow!(
                "failed to find number of iterations in db"
            ));
        };

        let memory = db.memory;
        let parallelism = db.parallelism;

        let Some(protected_key) = db.protected_key else {
            return Err(anyhow::anyhow!(
                "failed to find protected key in db"
            ));
        };
        let Some(protected_private_key) = db.protected_private_key else {
            return Err(anyhow::anyhow!(
                "failed to find protected private key in db"
            ));
        };

        let email = config_email().await?;

        let mut err_msg = None;
        for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                None
            };
            let password = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "Master Password",
                "Accessing this entry requires the master password",
                err.as_deref(),
                environment,
                true,
            )
            .await
            .context("failed to read password from pinentry")?;
            match rbw::actions::unlock(
                &email,
                &password,
                kdf,
                iterations,
                memory,
                parallelism,
                &protected_key,
                &protected_private_key,
                &db.protected_org_keys,
            ) {
                Ok((keys, org_keys)) => {
                    // the agent may have locked during the prompt
                    unlock_success(
                        state.clone(),
                        keys,
                        org_keys,
                        &db.entries,
                    )
                    .await?;
                    break;
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to unlock database");
                    }
                    err_msg = Some(message);
                }
                Err(e) => return Err(e).context("failed to unlock database"),
            }
        }
    }

    let state = state.lock().await;
    let Some(keys) = state.key(org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find decryption keys in in-memory state"
        ));
    };
    let entry_key = entry_key
        .map(|entry_key| decrypt_entry_key(entry_key, keys, last_entry_key))
        .transpose()?;
    let cipherstring = rbw::cipherstring::CipherString::new(cipherstring)
        .context("failed to parse encrypted secret")?;
    let plaintext = String::from_utf8(
        cipherstring
            .decrypt_symmetric(keys, entry_key)
            .context("failed to decrypt encrypted secret")?,
    )
    .context("failed to parse decrypted secret")?;

    Ok(plaintext)
}

// `last` keeps the key decrypted last with its cipherstring, so that the
// fields of one entry decrypt their key once
fn decrypt_entry_key<'a>(
    entry_key: &str,
    keys: &rbw::locked::Keys,
    last: &'a mut Option<(String, rbw::locked::Keys)>,
) -> anyhow::Result<&'a rbw::locked::Keys> {
    if last.as_ref().is_none_or(|(s, _)| s != entry_key) {
        let key_cipherstring =
            rbw::cipherstring::CipherString::new(entry_key)
                .context("failed to parse individual item encryption key")?;
        let entry_keys = rbw::locked::Keys::new(
            key_cipherstring.decrypt_locked_symmetric(keys).context(
                "failed to decrypt individual item encryption key",
            )?,
        );
        *last = Some((entry_key.to_string(), entry_keys));
    }
    // unwrap is safe here because it is set above if it wasn't already
    Ok(&last.as_ref().unwrap().1)
}

pub async fn decrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<()> {
    let plaintext = decrypt_cipher(
        state,
        environment,
        cipherstring,
        entry_key,
        org_id,
        &mut None,
    )
    .await?;
    respond_decrypt(sock, plaintext).await?;

    Ok(())
}

pub async fn decrypt_many(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    items: &[rbw::protocol::DecryptItem],
) -> anyhow::Result<()> {
    let mut plaintexts = Vec::with_capacity(items.len());
    let mut last_entry_key = None;
    for item in items {
        let plaintext = decrypt_cipher(
            state.clone(),
            environment,
            &item.cipherstring,
            item.entry_key.as_deref(),
            item.org_id.as_deref(),
            &mut last_entry_key,
        )
        .await
        .map_err(|e| format!("{e:#}"))
        .inspect_err(|e| log::warn!("{e}"));
        plaintexts.push(plaintext);
    }
    sock.send(&rbw::protocol::Response::DecryptMany { plaintexts })
        .await
}

pub async fn encrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    plaintext: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<()> {
    let cipherstring = {
        let state = state.lock().await;
        let Some(keys) = state.key(org_id) else {
            return Err(anyhow::anyhow!(
                "failed to find encryption keys in in-memory state"
            ));
        };
        let mut decrypted_key = None;
        let entry_key = entry_key
            .map(|entry_key| {
                decrypt_entry_key(entry_key, keys, &mut decrypted_key)
            })
            .transpose()?;
        rbw::cipherstring::CipherString::encrypt_symmetric(
            entry_key.unwrap_or(keys),
            plaintext.as_bytes(),
        )
        .context("failed to encrypt plaintext secret")?
    };

    respond_encrypt(sock, cipherstring.to_string()).await?;

    Ok(())
}

#[cfg(feature = "clipboard")]
pub async fn clipboard_store(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    text: &str,
) -> anyhow::Result<()> {
    // keep only a hash, so the secret does not stay in memory
    let copied: [u8; 32] = sha2::Sha256::digest(text).into();
    let text = text.to_string();
    // these calls wait for the display server, which may never answer
    let clipboard = tokio::task::spawn_blocking(move || {
        let mut clipboard = arboard::Clipboard::new().context(
            "no clipboard available (the agent was started outside a \
             graphical session)",
        )?;
        clipboard
            .set_text(text)
            .context("couldn't store value to clipboard")?;
        anyhow::Ok(clipboard)
    })
    .await??;

    let timeout = state.lock().await.clipboard_timeout;
    if timeout.is_zero() {
        // on X11 the text is gone once the last Clipboard is dropped
        std::mem::forget(clipboard);
    } else {
        let clear = tokio::spawn({
            let state = state.clone();
            async move {
                tokio::time::sleep(timeout).await;
                state.lock().await.clipboard_clear.remove(&copied);
                tokio::task::spawn_blocking(move || {
                    clear_clipboard(clipboard, copied);
                });
            }
        });
        let pending =
            state.lock().await.clipboard_clear.insert(copied, clear);
        if let Some(pending) = pending {
            pending.abort();
        }
    }

    respond_ack(sock).await?;

    Ok(())
}

#[cfg(feature = "clipboard")]
fn clear_clipboard(mut clipboard: arboard::Clipboard, copied: [u8; 32]) {
    // leave the clipboard alone if the user copied something else
    let current = clipboard.get_text().unwrap_or_default();
    let current: [u8; 32] = sha2::Sha256::digest(current).into();
    if current == copied {
        if let Err(e) = clipboard.clear() {
            log::warn!("couldn't clear clipboard: {e}");
        }
    }
}

#[cfg(not(feature = "clipboard"))]
pub async fn clipboard_store(
    sock: &mut crate::sock::Sock,
    _state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    _text: &str,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Error {
        error: "clipboard not supported".to_string(),
    })
    .await?;

    Ok(())
}

pub async fn version(sock: &mut crate::sock::Sock) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Version {
        version: rbw::protocol::VERSION,
    })
    .await?;

    Ok(())
}

async fn respond_ack(sock: &mut crate::sock::Sock) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Ack).await?;

    Ok(())
}

async fn respond_decrypt(
    sock: &mut crate::sock::Sock,
    plaintext: String,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Decrypt { plaintext })
        .await?;

    Ok(())
}

async fn respond_encrypt(
    sock: &mut crate::sock::Sock,
    cipherstring: String,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Encrypt { cipherstring })
        .await?;

    Ok(())
}

const KEYRING_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(30);

// runs secret-tool, which may wait for the user to open the wallet
async fn secret_tool(
    args: Vec<String>,
    input: Option<&[u8]>,
) -> anyhow::Result<(bool, Vec<u8>)> {
    use tokio::io::AsyncWriteExt as _;

    let mut child = tokio::process::Command::new(rbw::keyring::SECRET_TOOL)
        .args(args)
        .stdin(if input.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| {
            format!("failed to run {} (libsecret)", rbw::keyring::SECRET_TOOL)
        })?;
    if let Some(input) = input {
        // unwrap is safe because stdin was piped above
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input).await?;
    }
    let output =
        tokio::time::timeout(KEYRING_TIMEOUT, child.wait_with_output())
            .await
            .context("the system keyring did not answer")??;
    Ok((output.status.success(), output.stdout))
}

pub async fn forget_key() {
    let Ok(config) = rbw::config::Config::load_async().await else {
        return;
    };
    let mut args = vec!["clear".to_string()];
    args.extend(rbw::keyring::attributes(&config));
    let _ = secret_tool(args, None).await;
}

// in the background: a wallet that asks the user first must not hold up the
// unlock itself
fn remember_or_forget_key(keys: &rbw::locked::Keys) {
    let secret =
        zeroize::Zeroizing::new(rbw::base64::encode(keys.as_bytes()));
    tokio::spawn(async move {
        let Ok(config) = rbw::config::Config::load_async().await else {
            return;
        };
        if config.lock_timeout != 0 {
            forget_key().await;
            return;
        }
        let mut args = vec![
            "store".to_string(),
            format!("--label={}", rbw::keyring::label(&config)),
        ];
        args.extend(rbw::keyring::attributes(&config));
        match secret_tool(args, Some(secret.as_bytes())).await {
            Ok((true, _)) => {}
            Ok((false, _)) => {
                eprintln!("couldn't store the key in the system keyring");
            }
            Err(e) => {
                eprintln!(
                    "couldn't store the key in the system keyring: {e:#}"
                );
            }
        }
    });
}

// with lock_timeout = 0, unlocks with the key remembered in the system
// keyring; false when there is none or it no longer works
#[allow(clippy::await_holding_invalid_type)] // LOOKUP_LOCK, not the state
pub async fn unlock_remembered(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> bool {
    // one lookup at a time: a second one while the wallet asks for its
    // password can fail at once and fall back to pinentry. A caller that had
    // to wait takes the result of the lookup it waited for.
    static LOOKUP_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());
    let Ok(config) = rbw::config::Config::load_async().await else {
        return false;
    };
    if config.lock_timeout != 0 {
        return false;
    }
    let Ok(_guard) = LOOKUP_LOCK.try_lock() else {
        drop(LOOKUP_LOCK.lock().await);
        return !state.lock().await.needs_unlock();
    };
    let mut args = vec!["lookup".to_string()];
    args.extend(rbw::keyring::attributes(&config));
    let mut stored = match secret_tool(args, None).await {
        Ok((true, stored)) if !stored.is_empty() => stored,
        Ok(_) => return false,
        Err(e) => {
            eprintln!("couldn't read the key from the system keyring: {e:#}");
            return false;
        }
    };
    let decoded = rbw::base64::decode(stored.trim_ascii());
    stored.zeroize();
    let Ok(db) = load_db().await else {
        return false;
    };
    let Some(protected_private_key) = db.protected_private_key else {
        return false;
    };
    let mut bytes = match decoded {
        Ok(bytes) if bytes.len() == 64 => bytes,
        Ok(mut bytes) => {
            bytes.zeroize();
            forget_key().await;
            return false;
        }
        Err(_) => {
            forget_key().await;
            return false;
        }
    };
    let mut key = rbw::locked::Vec::new();
    key.extend(bytes.iter().copied());
    bytes.zeroize();
    match rbw::actions::unlock_with_key(
        rbw::locked::Keys::new(key),
        &protected_private_key,
        &db.protected_org_keys,
    ) {
        Ok((keys, org_keys)) => {
            unlock_success(state, keys, org_keys, &db.entries)
                .await
                .is_ok()
        }
        Err(e) => {
            // the password changed or the key was rotated
            eprintln!(
                "the remembered key no longer works ({e}), forgetting it"
            );
            forget_key().await;
            false
        }
    }
}

async fn config_email() -> anyhow::Result<String> {
    let config = rbw::config::Config::load_async().await?;
    config.email.map_or_else(
        || Err(anyhow::anyhow!("failed to find email address in config")),
        Ok,
    )
}

// the server ended this session (password change, deauthorized sessions):
// its tokens and a remembered key are dead, so the next command logs in again
#[allow(clippy::await_holding_invalid_type)] // SYNC_LOCK, not the state
pub async fn logged_out() {
    forget_key().await;
    let _guard = SYNC_LOCK.lock().await;
    let Ok(mut db) = load_db().await else {
        return;
    };
    db.access_token = None;
    db.refresh_token = None;
    if let Err(e) = save_db(&db).await {
        eprintln!("couldn't drop the session tokens: {e:#}");
    }
}

async fn load_db() -> anyhow::Result<rbw::db::Db> {
    let config = rbw::config::Config::load_async().await?;
    if let Some(email) = &config.email {
        rbw::db::Db::load_async(&config.server_name(), email)
            .await
            .map_err(anyhow::Error::new)
    } else {
        Err(anyhow::anyhow!("failed to find email address in config"))
    }
}

async fn save_db(db: &rbw::db::Db) -> anyhow::Result<()> {
    let config = rbw::config::Config::load_async().await?;
    if let Some(email) = &config.email {
        db.save_async(&config.server_name(), email)
            .await
            .map_err(anyhow::Error::new)
    } else {
        Err(anyhow::anyhow!("failed to find email address in config"))
    }
}

async fn config_base_url() -> anyhow::Result<String> {
    let config = rbw::config::Config::load_async().await?;
    Ok(config.base_url())
}

async fn config_pinentry() -> anyhow::Result<String> {
    let config = rbw::config::Config::load_async().await?;
    Ok(config.pinentry)
}

pub async fn subscribe_to_notifications(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    if state.lock().await.notifications_handler.is_connected() {
        return Ok(());
    }

    let config = rbw::config::Config::load_async()
        .await
        .context("Config is missing")?;
    let email = config.email.clone().context("Config is missing email")?;
    let db = rbw::db::Db::load_async(config.server_name().as_str(), &email)
        .await?;
    let access_token =
        db.access_token.context("Error getting access token")?;

    let notifications_url = config.notifications_url();
    // a server on plain http, such as vaultwarden on a LAN, needs ws://
    let notifications_url = notifications_url
        .strip_prefix("https://")
        .map(|rest| format!("wss://{rest}"))
        .or_else(|| {
            notifications_url
                .strip_prefix("http://")
                .map(|rest| format!("ws://{rest}"))
        })
        .unwrap_or(notifications_url);
    let websocket_url =
        format!("{notifications_url}/hub?access_token={access_token}");

    state
        .lock()
        .await
        .notifications_handler
        .connect(&websocket_url)?;

    Ok(())
}

pub async fn get_ssh_public_keys(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<Vec<String>> {
    let environment = {
        let state = state.lock().await;
        state.set_timeout();
        state.last_environment().clone()
    };
    unlock_state(state.clone(), &environment).await?;

    let db = load_db().await?;
    let mut pubkeys = Vec::new();

    for entry in db.entries {
        if let rbw::db::EntryData::SshKey {
            public_key: Some(encrypted),
            ..
        } = &entry.data
        {
            let plaintext = decrypt_cipher(
                state.clone(),
                &environment,
                encrypted,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                &mut None,
            )
            .await?;

            pubkeys.push(plaintext);
        }
    }

    Ok(pubkeys)
}

pub async fn find_ssh_private_key(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    request_public_key: ssh_agent_lib::ssh_key::PublicKey,
) -> anyhow::Result<ssh_agent_lib::ssh_key::PrivateKey> {
    let environment = {
        let state = state.lock().await;
        state.set_timeout();
        state.last_environment().clone()
    };
    unlock_state(state.clone(), &environment).await?;

    let request_bytes = request_public_key.to_bytes();

    let db = load_db().await?;

    for entry in db.entries {
        if let rbw::db::EntryData::SshKey {
            private_key,
            public_key,
            ..
        } = &entry.data
        {
            let Some(public_key_enc) = public_key else {
                continue;
            };
            let public_key_plaintext = decrypt_cipher(
                state.clone(),
                &environment,
                public_key_enc,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                &mut None,
            )
            .await?;
            let public_key_bytes =
                ssh_agent_lib::ssh_key::PublicKey::from_openssh(
                    &public_key_plaintext,
                )
                .map_err(anyhow::Error::new)?
                .to_bytes();

            if public_key_bytes == request_bytes {
                let private_key_enc =
                    private_key.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("Matching entry has no private key")
                    })?;

                let private_key_plaintext = decrypt_cipher(
                    state.clone(),
                    &environment,
                    private_key_enc,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                    &mut None,
                )
                .await?;

                return ssh_agent_lib::ssh_key::PrivateKey::from_openssh(
                    private_key_plaintext,
                )
                .map_err(anyhow::Error::new);
            }
        }
    }

    Err(anyhow::anyhow!("No matching private key found"))
}

#[cfg(test)]
mod test {
    use super::*;

    fn keys(byte: u8) -> rbw::locked::Keys {
        let mut bytes = rbw::locked::Vec::new();
        bytes.extend(std::iter::repeat_n(byte, 64));
        rbw::locked::Keys::new(bytes)
    }

    #[tokio::test]
    async fn test_unlock_does_not_skip_reprompt() {
        let secret = rbw::cipherstring::CipherString::encrypt_symmetric(
            &keys(0),
            b"secret",
        )
        .unwrap()
        .to_string();
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(
            crate::state::State {
                priv_key: None,
                org_keys: None,
                timeout: crate::timeout::Timeout::new().0,
                timeout_duration: std::time::Duration::ZERO,
                sync_timeout: crate::timeout::Timeout::new().0,
                sync_timeout_duration: std::time::Duration::ZERO,
                notifications_handler: crate::notifications::Handler::new().0,
                master_password_reprompt: [
                    sha2::Sha256::digest(&secret).into()
                ]
                .into(),
                master_password_reprompt_initialized: true,
                last_environment: rbw::protocol::Environment::default(),
                #[cfg(feature = "clipboard")]
                clipboard_timeout: std::time::Duration::ZERO,
                #[cfg(feature = "clipboard")]
                clipboard_clear: std::collections::HashMap::new(),
            },
        ));
        let environment = rbw::protocol::Environment::default();
        let mut last_entry_key = None;

        // both wait for the lock, the request in front of the unlock
        let held = state.lock().await;
        let (decrypted, unlocked, ()) = tokio::join!(
            decrypt_cipher(
                state.clone(),
                &environment,
                &secret,
                None,
                None,
                &mut last_entry_key,
            ),
            unlock_success(
                state.clone(),
                keys(0),
                std::collections::HashMap::new(),
                &[],
            ),
            async { drop(held) },
        );

        unlocked.unwrap();
        assert_eq!(
            decrypted.unwrap_err().to_string(),
            "failed to find decryption keys in in-memory state"
        );
    }

    #[test]
    fn test_decrypt_entry_key() {
        let account = keys(0);
        let [a, b] = [1, 2].map(|byte| {
            rbw::cipherstring::CipherString::encrypt_symmetric(
                &account,
                keys(byte).as_bytes(),
            )
            .unwrap()
            .to_string()
        });

        let mut last = None;
        for (entry_key, byte) in [(&a, 1), (&a, 1), (&b, 2), (&a, 1)] {
            let decrypted =
                decrypt_entry_key(entry_key, &account, &mut last).unwrap();
            assert_eq!(decrypted.as_bytes(), [byte; 64]);
        }
    }
}
