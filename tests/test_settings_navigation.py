"""Exercise the Settings entry point without a browser or a live Hilait server."""

import json
import subprocess
from pathlib import Path


APP = Path(__file__).resolve().parents[1] / "src/hilait/static/app.js"


def test_settings_order_and_first_section_default():
    script = APP.read_text(encoding="utf-8")
    settings_source = script.split("  function settings(", 1)[1].split("\n", 1)[0]
    settings_source = "function settings(" + settings_source

    runner = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(0, 'utf8');
function exercise(code) {
  let sections = [], selected = null;
  const context = {
    head: () => '',
    openModal: markup => {
      sections = [...markup.matchAll(/<button data-tab="([^"]+)">([^<]+)<\/button>/g)]
        .map(match => ({tab: match[1], label: match[2]}));
    },
    settingsTab: tab => { selected = tab; },
    $: selector => selector === '#modal .settings-nav'
      ? {onclick: null}
      : selector === '#modal .settings-nav button'
        ? {dataset: {tab: sections[0].tab}}
        : null,
  };
  vm.runInNewContext(code + '; settings();', context);
  const initial = selected;
  context.settings('backup');
  return {sections, initial, explicit: selected};
}
const original = exercise(source);
const buttons = source.match(/<button data-tab="[^"]+">[^<]+<\/button>/g);
const swapped = source.replace(buttons[0] + buttons[1], buttons[1] + buttons[0]);
const reordered = exercise(swapped);
process.stdout.write(JSON.stringify({original, reordered}));
"""
    result = subprocess.run(
        ["node", "-e", runner], input=settings_source, capture_output=True, text=True, check=True
    )
    observed = json.loads(result.stdout)
    sections = observed["original"]["sections"]
    assert [item["label"] for item in sections] == [
        "Approvals", "Agents", "Secrets", "Notifications", "Activity review", "Activity storage",
        "Passkeys", "Backup", "Updates", "Appearance",
    ]
    assert observed["original"]["initial"] == sections[0]["tab"]
    assert observed["original"]["explicit"] == "backup"
    assert observed["reordered"]["initial"] == observed["reordered"]["sections"][0]["tab"]


def test_compact_settings_menu_and_review_status():
    app = APP.read_text(encoding="utf-8")
    assert "createElement('optgroup')" in app
    assert "review-readiness" in app and "review-limits" in app
    assert "Nothing is reviewed automatically" in app
    assert "Require confirmation" not in app and "Ask me to confirm this account again" in app
