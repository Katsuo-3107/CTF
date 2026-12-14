# Scp: Request Smuggling & SSTI

**Event:** OmniCTF 2026 Quals · **Category:** Web · **Tools:** Burp Suite Professional, browser

**Flag:** `CTF{ganzir_was_already_in_the_fire_plan}`

---

## 1. Recon: the Employee Access Relay

The landing page is an internal configuration page, the **Employee Access Relay**, and it leaks key details about the network architecture:

* **Edge parser (outer proxy):** handles the HTTP request and prefers the `Transfer-Encoding: chunked` header.
* **Bridge parser (backend):** prefers `Content-Length` and treats whatever bytes remain as the next request.
* **Goal:** reach `GET /employee/session` with the header `X-Employee-Gate: internal` to unlock a session. The outer proxy blocks direct access to this endpoint.

The edge and the bridge disagree on how to find the end of a request (one uses TE, the other CL). That mismatch is exactly the condition for **HTTP Request Smuggling**.

<img width="2397" height="872" alt="image" src="https://github.com/user-attachments/assets/e8e55f25-2264-444b-a191-fbfc250e0011" />

---

## 2. Exploitation: HTTP/2 downgrade smuggling (H2.TE)

The front end speaks HTTP/2 but downgrades to HTTP/1.1 when talking to the backend, so an **H2.TE** attack applies. In Burp Suite I crafted an HTTP/2 request that smuggles a second request inside the first:

```http
POST /employee HTTP/2
Host: <instance-host>
Content-Type: text/plain
Content-Length: 236

POST /employee HTTP/1.1
Host: <instance-host>
Transfer-Encoding: chunked
Content-Length: 4

0

GET /employee/session HTTP/1.1
Host: <instance-host>
X-Employee-Gate: internal
Foo: x

```

<img width="1845" height="466" alt="image" src="https://github.com/user-attachments/assets/ff9d8ebc-9627-4ebb-a416-a53252ca682e" />

**How it works:**

* **Edge:** converts HTTP/2 to HTTP/1.1 and keeps the injected `Transfer-Encoding: chunked` header. It reads up to the `0` chunk, considers the first request finished, and forwards the whole packet.
* **Backend (bridge):** sees `Content-Length: 4`, so it reads only up to just after the `0`.
* The leftover bytes in the backend's buffer are the second request, `GET /employee/session ...`. The backend treats it as the start of a new, legitimate request coming from the internal network.

The result: the backend processes my hidden request and returns a valid **JSON Web Token (JWT)** for the user `cassie` (visible in Burp's JSON Web Token tab).

<img width="887" height="560" alt="image" src="https://github.com/user-attachments/assets/ebaaf7b4-53d4-490e-a53f-bac79bb47d8f" />

---

## 3. Finding the SSTI (Renderer)

With a valid session I get access to the **Renderer** (a preview tool for emergency notification templates). Its **Operator Notes** panel exposes backend details:

* **Engine:** Jinja2 (Python template engine).
* **Variables:** `wave`, `vector`.
* **Helper:** `read_file(path)`, a custom function injected into the template environment.
* **Target (flag copy):** `/flag.txt`.

The application renders whatever is typed into the "Template source" box with Jinja2, so it is vulnerable to **Server-Side Template Injection (SSTI)**.

---

## 4. Getting the flag

There is no need for a complex sandbox escape (`__class__.__base__...`): the backend already exposes `read_file(path)` in the template context. Payload for the **Template source** box:

```jinja2
wave: {{ read_file('/flag.txt') }}
vector: Ganzir lower transit spine
```

Clicking **Render Template** makes Jinja2 evaluate `{{ }}` and call `read_file('/flag.txt')`; the content appears in the **Rendered Preview**.

<img width="1452" height="590" alt="image" src="https://github.com/user-attachments/assets/b256eccc-6e49-417c-b4b7-e2b56a20fa4b" />

**Flag:** `CTF{ganzir_was_already_in_the_fire_plan}`

---

## Takeaways

* **Root cause:** a front end and a back end that disagree on message framing. Never trust a header that only one of the two parsers honors.
* **Defense:** reject requests that carry both `Content-Length` and `Transfer-Encoding`, use HTTP/2 end to end, and strip hop-by-hop or smuggling-prone headers when downgrading.
* **SSTI:** never render user input as a template; if previews are needed, use a sandboxed engine and do not expose file-reading helpers.
