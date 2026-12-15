# Using the iya-sts Remote PEP

This library can ask iya-sts's authorization policy whether a signed-in person (a validated `SamlLogin`) may do something to a resource in your application, through an embedded **Remote PEP** (Policy Enforcement Point). The PEP is the package [`IyaSec.IyaPep`](https://github.com/rcbj/iya-pep-csharp) 0.1.0, namespace `IyaSec.IyaPep`. This library builds it from your configuration (`IyaSec.Saml.EmbeddedPep`), turns a SAML 2.0 sign-in into the PEP's subject, and hands it policy-change events from its Shared Signals stream. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206).

The PEP never permits by default. A decision is a Permit, a Deny or Unavailable, and Unavailable (no policy held yet, iya-sts unreachable, or a failure while deciding, which the PEP catches) must be treated as a refusal. `EmbeddedPep.HttpStatus` is 200 for a Permit and 403 for a Deny and for Unavailable alike, never a 5xx a client might retry into a different answer. Whether the person is signed in at all (401) is your application's question, asked before the PEP's.

`Decide` does not throw. A failure is an Unavailable decision. The application's name is this service provider's entityID.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, per request (`POST /access/v1/evaluation`) | this process, with the PEP's own XACML engine |
| Dependency | `IyaSec.IyaPep` (a package reference; the engine is not vendored and thumbprints are not reimplemented) | the same package. `local` is the default mode |
| Latency | one HTTPS round trip per decision | none after the first pull |
| When iya-sts is down | every decision is Unavailable, and the Permit cache (if on) is emptied | decisions continue with the policies held |
| Policy changes | at once | on the `pep-policies-changed` event, or the next poll |
| Decision records | written by iya-sts | sent by the PEP to iya-sts's audit log |

Pick `central` when decisions are infrequent or must reflect a change immediately, and `local` when decisions are on a hot path or must survive a short outage. Both modes give the same answer for the same request: `local` maps the request through the realm's catalogue exactly as iya-sts does.

## Before you start: set up iya-sts

You need an iya-sts release with embedded-PEP support (iya-sts #2026, #2027 and #2028). The steps below use the management API; `$API` is `https://<host>/realm/<realm>/admin-api` (or `https://<host>/admin-api` for the default realm) and `$TOKEN` a token for it with write access. Every step has a console equivalent, named after it. `scripts/configure_iya_sts.py --pep` does steps 2 to 6 for the demo.

### 1. Register the application

Register the service provider from its metadata. The install script does this. The application's identifier is this library's `entityId`, which is the PEP's `application` unless you set one.

### 2. Create the PEP's service account

A directory account with no password, owned by `admin-write`, in the group `remote-peps`. The demo's account is `pep-saml2-sp-csharp-demo` (`--pep-name`).

### 3. Make the PEP's key, certify it and bind the PEP

An EC P-256 key the PEP alone holds, mode 0600. The certificate request's common name is the account name, never `localhost`. Certify it and bind it to the application with `xacml/issue-pep-credential`. Thumbprints are `SigningKey.PemThumbprint` (RFC 7638). This library does not compute one of its own.

### 4. Declare the claims your policy reads

The realm's AuthZEN catalogue has one row per claim. Subject claims without a row are dropped, not refused. Resource, action and context members without a row are refused, so the decision is a Deny. The demo's install script writes `subject.acr` → `urn:example:acr`, and relies on `urn:sts:xacml:attribute:attr1` for the directory attribute `attr1`. The AuthZEN case table's own catalogue maps `subject.acr` to `urn:saml-sp:acr`.

### 5. Write the policy

The demo writes an ALFA policy onto the application's own fine-grained authorization policy and enforces that policy. It does not call `xacml/set-root`. A policy under another PolicyId is left alone. The script's PolicyId is `urn:saml-sp-demo:samlspdemo:orders`.

`read` on an `order` is permitted when the sign-in carried an AuthnContextClassRef. `read` on `attribute-protected` is permitted when `attr1` is `abc123`. Anything else, including `write` on an order, is denied.

### 6. (`local` with signals) let the event through

If the application's entry restricts its Shared Signals streams with `ssfAllowedEvents`, add `urn:iya:sts:secevent:event-type:pep-policies-changed` to it. Otherwise the PEP doesn't hear of a change until its fallback poll. The install script adds the event only when the application already restricts events.

## Build

The PEP is optional, as the Rust crate's `pep` feature is:

- **A plain build has no PEP.** `dotnet build` needs nothing beyond nuget.org. A configuration with a `pep` section is refused when it is read: `pep is configured, and this build has no embedded PEP (build IyaSec.Saml2Sp with -p:IyaPep=true; see docs/remote-pep.md)`. A `pep: null` is no section. `ConfigFile.PepBuilt` says which build this is.
- **`-p:IyaPep=true` builds it in** (the `IYA_PEP` constant, `Directory.Build.props`), against `IyaSec.IyaPep` packed from [iya-pep-csharp](https://github.com/rcbj/iya-pep-csharp) at the commit `iya-pep.commit` names. The pin is a full SHA, never a branch.

  ```sh
  sh scripts/pack_iya_pep.sh iya-pep.commit /nupkg
  dotnet build -p:IyaPep=true
  ```

  `nuget.config` lets `IyaSec.IyaPep` come only from `/nupkg`, never from nuget.org.
- **The images and the release build with it.** The test image runs the suite twice: with the PEP, where none of its tests is skipped, and then without it, where a `pep` section must be refused. The demo image (the demo and `saml2-sp`) is built with the PEP. `publish.yml` packs `IyaSec.IyaPep` the same way and packs this library with `-p:IyaPep=true`. The package carries `IyaSec.IyaPep.dll` in its own `lib` folder rather than depending on a package nuget.org does not serve.

The SDK stays `mcr.microsoft.com/dotnet/sdk:10.0`. Do not run the .NET SDK on the host. The unit suite is `docker build --target test .`.

In a build with the PEP, a `pep` section is ignored only when it is absent. A section that names no `mode` is `local`.

## Configure

Add a `pep` section to `saml.json`. The PEP is off unless it is present.

```json
"pep": {
  "name": "pep-orders",
  "mode": "local",
  "assertionKey": "pep-key.pem"
}
```

| Member | Default here | What it is |
|---|---|---|
| `name` | required | The PEP's service account (step 2). |
| `mode` | `local` | `local` (the PEP pulls its application's policies and decides in process) or `central` (it asks iya-sts for every decision). |
| `assertionKey` | required | The PEP's private key in PEM: a path. A relative one is resolved against the configuration file's directory to an absolute path. The PEP reads the file itself, and again when it changes. |
| `pdpUrl` | the identity provider's entityID. iya-sts's SAML entityID is the realm's issuer, so this is the service's URL with the realm prefix | iya-sts, with `/realm/<id>` for a realm. When that entityID is not an http(s) URL, name the service here. |
| `application` | `entityId` | The application the PEP is bound to (step 3). |
| `clientId` | `sts-remote-pep` | The client the PEP's assertion is presented through. |
| `signals` | on when this library's receiver runs (an `ssf` object, and `signals` not `false`) | Whether a signal stream hands over policy-change events. Without one, `local` polls at `pollIntervalMs`. |
| `pollIntervalMs` | 15000 | `local` without a signal stream. |
| `fallbackPollMs` | 300000 | `local` with one, in case an event is lost. |
| `heartbeatIntervalMs` | 30000 | How often the PEP reports to iya-sts. |
| `permitCacheMs` | 0 (off) | `central` only: reuse a Permit for this long, at most 60000. A policy-change event clears it, and so does a failed evaluation or a failed heartbeat. |
| `permitCacheMaxEntries` | 10000 | `central` only: the most Permits the cache holds, from 1 to 1000000. Over the cap the least recently used is evicted; expired Permits are dropped when read and swept. |
| `supportedObligations` | `[]` | The obligation types your application discharges. |
| `decisionRecords` | `true` | `local`: send each decision to iya-sts's audit log. |
| `tlsCa` | `idpCa` (the PEM) | PEM trust anchors for iya-sts's TLS. |
| `timeoutMs` | 10000 | Per request to iya-sts. |

An unknown member is refused. `ServiceProvider.Create` and `FromFile` start the PEP after the identity provider's metadata is read (the `pdpUrl` default needs its entityID). `Start` registers and, in `local` mode, pulls once. An unreachable service is retried on the PEP's own thread. Decisions are Unavailable until then. If `pdpUrl` was not in the section and the package's detail starts with `pep.pdpUrl`, the message adds that the identity provider's entityID is not iya-sts's URL.

`ssf.clientCertificate` and `ssf.clientKey` are the receiver's own TLS client identity: both or neither (PEM, a path relative to the configuration, or a placeholder). They must parse as a certificate and a PKCS#8 key (`BEGIN PRIVATE KEY`). The demo presents that pair, and falls back to the SP key pair. The install script asks iya-sts to issue the pair (`issue-tls-client-certificate`, key algorithm `ec-p256`, label `saml2-sp-csharp demo SSF`). The certificate's common name is readable. The SP certificate is not added to the process-wide truststore, and an anchor an earlier run stored on the application is removed.

## Decide

```csharp
var sp = ServiceProvider.FromFile("saml.json", null, null);
var access = Access.Of("read", "order", orderId);
var decision = sp.DecideSession(receiver.SessionIndex, localId, login, access);
var status = EmbeddedPep.HttpStatus(decision); // 200 for a Permit, 403 for anything else
```

`HttpStatus` returns 200 only when the decision is a Permit. The demo's two protected pages take their status from it.

`Access.Of(action, resourceType, resourceId)` carries the AuthZEN action and resource. Resource properties, action properties and context are maps of JSON values, each declared in the catalogue (step 4).

**The subject** comes from the sign-in, never from a request header (`EmbeddedPep.SubjectOf`):

- **id:** `SamlLogin.Username()`: the first non-empty value of `username`, `preferred_username`, `urn:oid:0.9.2342.19200300.100.1.1`, `uid` and `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name`, else the NameID.
- **properties:** the attributes (by Name, and by FriendlyName when that is not also a Name): one value as a string, several as an array. `AuthnContextClassRef` is `acr`. `amr`, or the AD FS claim `http://schemas.microsoft.com/claims/authnmethodsreferences`, is `amr`. `AuthnInstant` is `auth_time` in epoch seconds when it is after the Unix epoch.

Only the properties the catalogue declares are sent.

**Ended sessions.** `DecideSession` checks the session index first. A session that is not tracked, or whose expiry is in the past, is a Deny (`no signed-in session`). iya-sts is not asked. Sign-out calls `Untrack`. An ending CAEP or RISC event calls the same removal.

**Without a `pep` section**, every decision is Unavailable (`no pep section is configured`). `HttpStatus` is still 403.

### Obligations

A Permit can carry obligations, which your application must carry out before it grants the access. The PEP only hands you obligations of types you list in `supportedObligations`. A Permit carrying any other obligation is turned into a Deny.

## Receive policy-change events

In `local` mode, and in `central` mode with a Permit cache (`EmbeddedPep.WantsEvents`: the mode ends with `local`, or `permitCacheMs` is greater than 0), the PEP wants to hear when the policies change. Give the receiver the PEP before `Start`:

```csharp
receiver.UsePep(sp.Pep);
receiver.AddSubjects(true);
receiver.Start();
```

`Start` checks the TLS client key before any network call. It then asks the stream for `urn:iya:sts:secevent:event-type:pep-policies-changed`, verifies each SET like every other one, and hands the event body to `OnPolicyEvent`. A stream that already exists is updated with PATCH to ask for the missing types. If the transmitter refuses, the receiver still starts and the PEP is told the event is excluded.

The receiver tells the PEP how its stream is doing: `requested` or `excluded` at start and after each good poll, and `down` after a failed poll and on `Stop`.

It also tells the transmitter whose events it wants. Add Subject and Remove Subject are on by default. Each `Track` queues Add Subject for the person's subject attribute and email, with `verified: true`. `Untrack`, and an event that ends the session, queue Remove Subject for each identifier no other local session holds. A refusal is reported once and never fails the sign-in. Both go out on the poll thread, once, and are never retried. A 403 is a warning. Other failures are errors. At most 1000 calls are queued. `"ssf": {"addSubjects": false}` turns this off.

The application's opaque subject `{"format": "opaque", "id": "<entityID>"}` is added at start, ahead of the people, and is never removed.

## Operate it

- **Health.** `pep.Status()` reports whether the PEP is registered and running, whether it holds a policy, its decision counters and its current problems. `EmbeddedPep.StatusMap` turns that into a map. It holds no secret. The demo puts it on `GET /live-status` under `pep` when the file has a `pep` section, and on `GET /pep-status` (401 without a sign-in, body `{"signedIn":false}`).
- **In the console.** The PEP appears under **Protocols → XACML → Remote PEPs**.
- **Rotating the key.** Generate a new key, certify it with `issue-pep-credential`, and replace the file. The PEP reads the file again when it changes (`ReloadKey`).
- **Audit.** In `local` mode each decision becomes an audit row in iya-sts. In `central` mode iya-sts records its own.

## Credentials

The SAML key pair (`privateKey` / `certificate`) signs AuthnRequests and decrypts assertions. The Shared Signals receiver presents its own TLS client certificate (`ssf.clientCertificate` / `ssf.clientKey`), and falls back to the SAML key pair without one. The PEP uses neither.

`Build` refuses a configuration whose `assertionKey` has the same `SigningKey.PemThumbprint` as `privateKey` or as `ssf.clientKey`. The messages are `pep.assertionKey is the service provider's privateKey (its signing, decryption and TLS client key); the PEP needs a key of its own` and `pep.assertionKey is ssf.clientKey (the Shared Signals receiver's TLS client key); the PEP needs a key of its own`. `SignalsReceiver.Start` refuses before any network call when the receiver's TLS client key is the PEP key: `the receiver's TLS client key (ssf.clientKey, or the SP's privateKey it falls back to) is pep.assertionKey; the PEP needs a key of its own`.

`tlsCa` (default the `idpCa` PEM) verifies iya-sts for the PEP's calls.

## The demo

With a `pep` section, the demo protects `GET /attribute-protected` (`Access.Of("read", "attribute-protected", "attr1")`) and `/orders/<id>` (`read` on GET, `write` on any other method, type `order`, id the path segment). No sign-in is 401. The status after that is `HttpStatus`: 200 on a Permit, 403 on a Deny and on Unavailable. When the service provider will not load, the page is 403 (`No decision could be asked for: the service provider is not configured`). The demo keeps one session, the `saml2_sp_csharp_sid` cookie. The page shows the username when the assertion carries one, and the NameID otherwise. The signed-in pages' top bar links `/`, `/attribute-protected` and `/orders/42`. Sign out is a form posting to `/logout`.

`python3 scripts/configure_iya_sts.py --pep local` (or a bare `--pep`) or `--pep central` (`--pep-name`, default `pep-saml2-sp-csharp-demo`) does steps 2 to 6, gives the test user `attr1=abc123`, and writes the `pep` section. The receiver's key and certificate land at `generated/ssf-client.key` (mode 0600) and `generated/ssf-client.crt`. `--dry-run` lists every call and prints no secret.

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement**. That tab is four collapsible panes (Decisions, Cached policy, The PEP, and Control plane). Denied counts refusals. With no PEP configured it says there is no policy enforcement point. `demo/public/pep.js` redraws it every 2 seconds from `GET /pep-status.html`. `GET /pep-status` is the same status as JSON. Both are 401 without a sign-in.

`python3 scripts/live_iya_sts.py --pep` checks the two pages against a fresh iya-sts in central mode, then again with a local copy of the same configuration, for the test user and for a second user given `attr1=not-abc123`, and then changes the application's own policy and waits for the signal stream. The nightly path without `--pep` stays on ports 18526 and 18626. `python3 scripts/live_ui.py` does the sign-in in a headless browser. Its ports are 18519 and 18619. `python3 scripts/live_authzen.py` runs the case table with one PEP per mode. Its ports are 18518 and 18618.

## See also

- [`IyaSec.IyaPep`](https://github.com/rcbj/iya-pep-csharp): `Pep.Create`, `Config`, `KeyThumbprint`, `ReloadKey`, `Start`, `Stop`, `Close`, `Decide`, `OnPolicyEvent`, `SetEventStream`, `PullNow`, `Status`. `Decision.HttpStatus` is 200 only for a permit, otherwise 403. `Subject.User` and `Access.Of` build the request.
- iya-sts's [Remote PEP page](https://rcbj.github.io/iya-sts/v1.2.0/remote-pep.html).
- iya-sts's [CAEP events page](https://rcbj.github.io/iya-sts/v1.2.0/caep-events.html): the `pep-policies-changed` event.
