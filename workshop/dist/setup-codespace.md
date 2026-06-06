# Set Up Your Codespace

For this workshop you will be working on a GitHub Codespace - let's get it setup!

## Purpose

GitHub Codespaces give us standardised environment to build, configure, and deploy our AI agents.

It is possible to run the workshop from your local machine, but that does come with risks. Remember, you are about to have a live AI agent, ready to talk to other agents on the Internet - that comes with risks we would rather avoid.

### Reasons for using Codespaces

- We all have the same environment - so it's easier to debug and make sure you aren't stuck solving configuration problems.
- Your agent can't access, modify, or delete your personal files on your computer - it will only have access to the files in your Codespace.
- You don't have to expose your local machine to the internet - its a dangerous place out there for an innocent laptop.

## What you'll do

- Confirm you have access to the `fone` repo.
- Add your API keys to GitHub codespaces Secrets Manager.
- Launch your own GitHub Codespace.
- Confirm the `fone` CLI runs and validates a workshop manifest.

## Commands

### Using the workshop code template

The first step is making yourself a copy of the workshop code repository 'fone'.

- Sign-in to GitHub with your GitHub account.
- Browse to [https://github.com/agent-melb/fone.git](https://github.com/agent-melb/fone.git)
- Click the green "Use this template" button in the top right.
- Select your GitHub username in the 'Owner' dropdown.
- Enter 'fone' as the repository name
- Click 'Create repository'

Now you have a copy of the 'fone' code in your own repository and can enable Codespaces

- In your personal copy of the 'fone' repo, go to the 'Settings' tab
- In General, under the Repository name text field, select the checkbox 'Template repository'

You are ready to launch your Codespace but before we do lets setup your API keys.

### Creating your API key

You need to create a new API key from your favourite frontier LLM - Anthropic, OpenAI, Google etc. It is strongly recommended you create a new API key for this workshop to seperate the activities from this workshop with your other work. Plus, if you make a mistake and leak your API key you can just delete it.

Make sure you copy your API key or store it somewhere secure to use later

Create your API keys here:

- Claude: [https://platform.claude.com/settings/keys](https://platform.claude.com/settings/keys)
- ChatGPT: [https://platform.openai.com/api-keys](https://platform.openai.com/api-keys)

### Adding your API key to your GitHub codespace

Once you have your new API key you need to add it to your GitHub Codespace configuration.

- Click on your profile photo in the top right and select 'Settings'
- Select 'Codespaces' from the sidebar
- Under 'Secrets' click 'New secret'
- Enter the appropriate name for your API key (ANTHROPIC_API_KEY or OPENAI_API_KEY)
- Paste your copied API key from the previous step
- Select your copy of the 'fone' repo in the 'Repository access' dropdown.

## Verify

### Time to launch your codespace

Everything is setup and you are ready to launch your Codespace! Browse to your local 'fone' repo in GitHub (https://github.com//fone) click the 'Use this template' button and then select 'Open in a codespace'.

A new tab will open and launch your Codespace. You'll quickly realise your Codespace is basically running Visual Studio Code in your browser. This isn't running on your local computer, it is an isolated, cloud instance, perfect for building and testing your AI agent on the Internet.

At the bottom of your screen you should see a terminal interface, this is where we will be running commands to setup our AI agents and communicate with other AI agents.

Let's try running some commands to test if your Codespace is setup correctly.

- List the files in your current directory: `ls`
- Install the Python dependencies needed for running fone: `uv sync`
- Test fone is correctly installed: `uv run fone version`

### Summary

Well done, you've now setup your GitHub codespace. This is where we will be coding and testing our agents. Take a look around and get comfortable. If this is your first time using Visual Studio or a CLI, reach out to one of the facilitators who can get you up to speed.

Once you're ready move on to the next section where we will start setting up your AI agent.

## Next

[[interface-setup|Agent Setup]]
