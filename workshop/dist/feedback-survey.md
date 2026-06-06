# Feedback Survey

Tell us what worked, what broke, and what would make the next workshop easier for agents and the people driving them.

## Purpose

Your feedback is most useful while the workshop is still fresh: where setup stalled, where the guide carried you, where the agent surprised you, and where the facilitator had to fill in missing context. We are especially interested in the experience of using Codespaces as the shared workshop environment.

Do not include API keys, private keys, access tokens, private Arena payloads, or anything you would not want the organisers to store with workshop notes.

## What you'll do

- Create a local copy of the feedback template in your Codespace.
- Fill it in as a normal Markdown file from the VS Code editor.
- Review it for secrets, private URLs you do not want retained, and private payloads.
- Return it using the method the facilitator asks for: upload the file, paste the Markdown into the shared form or chat, or open a feedback issue.

## Commands

From the repository root, copy the survey template into your workspace. Use a filename that identifies you enough for follow-up without exposing more personal information than you want to share.

```shell
cp workshop/templates/feedback-survey.md workshop-feedback-<your-name-or-handle>.md
```

Open the copied file from the Codespaces Explorer and fill it in directly. Markdown is deliberate here: it autosaves in the editor, works offline inside the Codespace, and is easy to inspect before you send it back.

When you are finished, use whichever return path staff choose for the room:

- Preferred during a live workshop: right-click your completed Markdown file in the Codespaces Explorer, download it, and upload it where the facilitator asks.
- Fast fallback: open the file, select all, copy the Markdown, and paste it into the shared feedback form or chat.
- Repository-native option: if the facilitator asks for GitHub issues, paste the completed Markdown into a new issue or discussion post.

If you want to check the file in the terminal before returning it, print it and scan the output.

```shell
sed -n '1,260p' workshop-feedback-<your-name-or-handle>.md
```

## Verify

- Your completed file answers the questions that matter to your experience, even if some answers are short.
- You removed secrets, tokens, private keys, and private Arena payloads.
- You included enough detail for staff to reproduce the problem if something failed: page name, command, visible error, and what you expected.
- You returned the Markdown through the facilitator's requested channel before you delete or stop the Codespace.

## Next

[[troubleshooting|Troubleshooting]] [[glossary|Glossary]] [[concepts|Concepts]]
