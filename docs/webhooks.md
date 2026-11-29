# Webhook integration guide

This guide describes the webhook behavior of Fail2ban-UI and provides practical integration patterns. For the full provider settings reference, see [alert-providers.md](alert-providers.md#webhook).

## Integration model

Fail2ban-UI sends a generic JSON payload by default. Some platforms accept it directly. Chat tools that expect a `text` field get one when you set **Payload format** to **Chat message**. Other platforms require a transformer or relay in between.

Example payload:

```json
{
  "event": "ban",
  "ip": "203.0.113.42",
  "jail": "sshd",
  "hostname": "edge-01",
  "country": "DE",
  "failures": "5",
  "whois": "...",
  "logs": "...",
  "timestamp": "2026-03-14T11:45:00Z"
}
```

The `event` field is `"ban"`, `"unban"`, or `"test"` (sent by the test button).

## Direct webhook examples

### ntfy

* Webhook URL: `https://ntfy.example.com/fail2ban-alerts` (the topic must be part of the URL path)
* Method: `POST`
* Optional headers:
  * `Title: Fail2ban Alert`
  * `Priority: high`
  * `Tags: rotating_light`
  * `Authorization: Bearer <token>` (for protected instances)

### Generic internal endpoint

* Webhook URL: `https://alerts.internal.example/api/fail2ban`
* Method: `POST`
* Header example: `Authorization: Bearer <service-token>`

## Chat tools

Mattermost, Slack, Rocket.Chat, and Google Chat accept only a body with a `text` field, and answer the generic payload with an error such as `400 Bad Request`.

1. Create an incoming webhook in the chat tool and copy its URL.
2. In Fail2ban-UI, paste the URL into **Webhook URL**.
3. Set **Payload format** to **Chat message**.
4. Save the settings and click **Send test webhook**.

Fail2ban-UI then sends one short message per event, in the language of the UI:

```json
{
  "text": "Fail2ban banned 203.0.113.42 in the sshd jail on edge-01.\nCountry: DE, Failed attempts: 5"
}
```

The message leaves out the Whois data and the log lines. For Discord, append `/slack` to the webhook URL.

## Relay integrations

Some APIs do not consume the generic payload as-is. The Telegram Bot API, for example, expects `chat_id` and `text` fields. In these cases, use a relay or automation layer such as n8n, Node-RED, Make, or a small custom service.

### Option 1: n8n flow

1. In Fail2ban-UI, set the webhook URL to your n8n webhook endpoint.
2. In n8n, build the flow:
   * Trigger: a Webhook node receives the Fail2ban-UI payload.
   * Transform: a Set or Function node builds the message text.
   * Action: a Telegram node (`sendMessage`) sends it, using the bot token and chat ID.

Example message template:

```text
[Fail2ban] {{$json.event | upperCase}}
IP: {{$json.ip}}
Jail: {{$json.jail}}
Host: {{$json.hostname}}
Country: {{$json.country}}
Time: {{$json.timestamp}}
```

### Option 2: Minimal relay service

Build a small HTTP service that:

1. Accepts the Fail2ban-UI payload.
2. Formats a concise text message.
3. Calls `https://api.telegram.org/bot<TOKEN>/sendMessage` with `chat_id` and `text`.

The same approach works for Teams and for other tools that need their own body.
