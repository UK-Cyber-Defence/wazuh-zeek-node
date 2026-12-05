# secrets/

Docker only. Put the Wazuh registration (enrolment) password in
`secrets/wazuh-registration.pass`, readable by its owner only:

```bash
install -m 0600 /dev/null secrets/wazuh-registration.pass
${EDITOR:-vi} secrets/wazuh-registration.pass
```

Compose mounts it into the agent container as a secret at
`/run/secrets/wazuh_registration_password`. Everything in this folder except
this file is ignored by git; never commit the password.
