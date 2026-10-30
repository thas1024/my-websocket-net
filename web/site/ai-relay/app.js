// Relay's docs landing. The snippets are literals in this file: the page has to
// work with the network turned off, which is also the only way to demo it.
(function () {
  'use strict';

  var SNIPPETS = {
    curl:
      'curl https://api.relay.internal/v1/chat/completions \\\n' +
      '  -H "authorization: Bearer $RELAY_KEY" \\\n' +
      '  -H "content-type: application/json" \\\n' +
      '  -d \'{"model":"auto","messages":[{"role":"user","content":"ping"}]}\'',
    python:
      'from openai import OpenAI\n\n' +
      'client = OpenAI(base_url="https://api.relay.internal/v1",\n' +
      '                api_key=os.environ["RELAY_KEY"])\n\n' +
      'r = client.chat.completions.create(\n' +
      '    model="auto",\n' +
      '    messages=[{"role": "user", "content": "ping"}],\n' +
      ')',
    node:
      'import OpenAI from "openai";\n\n' +
      'const client = new OpenAI({\n' +
      '  baseURL: "https://api.relay.internal/v1",\n' +
      '  apiKey: process.env.RELAY_KEY,\n' +
      '});\n\n' +
      'const r = await client.chat.completions.create({\n' +
      '  model: "auto",\n' +
      '  messages: [{ role: "user", content: "ping" }],\n' +
      '});'
  };

  var snippet = document.querySelector('#snippet code');
  var tabs = document.querySelectorAll('.tabs button');

  for (var i = 0; i < tabs.length; i++) {
    tabs[i].addEventListener('click', function () {
      for (var j = 0; j < tabs.length; j++) {
        tabs[j].setAttribute('aria-selected', tabs[j] === this ? 'true' : 'false');
      }
      var text = SNIPPETS[this.getAttribute('data-lang')];
      if (snippet && text) snippet.textContent = text;
    });
  }

  var copy = document.getElementById('copy');
  if (copy) {
    copy.addEventListener('click', function () {
      if (!snippet) return;
      var button = this;
      navigator.clipboard.writeText(snippet.textContent).then(function () {
        button.textContent = 'copied';
        setTimeout(function () {
          button.textContent = 'copy';
        }, 1400);
      });
    });
  }

  // The table says "checked just now" in words, so it should not be a lie for
  // very long.
  var checked = document.getElementById('checked');
  if (checked) {
    var started = Date.now();
    setInterval(function () {
      var minutes = Math.floor((Date.now() - started) / 60000);
      checked.textContent =
        minutes === 0 ? 'checked just now' : 'checked ' + minutes + 'm ago';
    }, 30000);
  }
})();
