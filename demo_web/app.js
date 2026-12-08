// app.js - sends the C6, C8 and C10 requests exactly as written in the
// buttons' data-body / data-token attributes, so each click is one packet
// with a known body. Replies are shown under the cards.
const output = document.getElementById('output');

async function send(button) {
  const request = { headers: {} };
  let url = button.dataset.get;
  if (button.dataset.post) {
    url = button.dataset.post;
    request.method = 'POST';
    request.headers['Content-Type'] = 'application/x-www-form-urlencoded';
    request.body = button.dataset.body;
  }
  if (button.dataset.token) {
    request.headers['Authorization'] = 'Bearer ' + button.dataset.token;
  }
  try {
    const reply = await fetch(url, request);
    output.textContent = `${request.method || 'GET'} ${url} -> ${reply.status}\n` +
                         await reply.text();
  } catch (error) {
    output.textContent = `${url} failed: ${error}. Is server.py still running?`;
  }
}

document.querySelectorAll('button[data-post], button[data-get]').forEach(button =>
  button.addEventListener('click', () => send(button)));
