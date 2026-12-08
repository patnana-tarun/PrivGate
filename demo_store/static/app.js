// app.js - Circuit Bazaar demo store: the developer page's "Try it" buttons
// and the support page's example message.

// Developers page: run the call shown in the code box, exactly as written.
document.querySelectorAll('[data-try]').forEach(button => {
  button.addEventListener('click', async () => {
    const kind = button.dataset.try;
    const shown = document.getElementById(`${kind}-call`).textContent;
    const reply = document.getElementById(`${kind}-reply`);
    let response;
    try {
      if (kind === 'orders') {
        const token = shown.match(/Bearer (\S+)/)[1];
        response = await fetch('/api/v1/orders', { headers: { Authorization: `Bearer ${token}` } });
      } else {
        response = await fetch(shown.trim().split(' ')[1]);
      }
      reply.textContent = `HTTP ${response.status}\n${await response.text()}`;
    } catch (error) {
      reply.textContent = `Request failed: ${error}`;
    }
  });
});

// Developers page, edge cases: POST the body shown in the box, unchanged.
// "big-request" is built here: 10 000 letters, then a password at the end.
document.querySelectorAll('[data-edge]').forEach(button => {
  button.addEventListener('click', async () => {
    const name = button.dataset.edge;
    const body = name === 'big-request'
      ? 'notes=' + 'a'.repeat(10000) + '&password=LateSecret9'
      : document.getElementById(`edge-${name}-body`).textContent;
    const reply = document.getElementById(`edge-${name}-reply`);
    try {
      const response = await fetch(`/api/v1/edge/${name}`,
        { method: 'POST', headers: { 'Content-Type': button.dataset.type }, body });
      reply.textContent = `HTTP ${response.status}\n${await response.text()}`;
    } catch (error) {
      reply.textContent = `Request failed: ${error}`;
    }
  });
});

// Support page: fill in a realistic message with an e-mail, a card number
// and a phone number.
const example = document.querySelector('[data-example]');
if (example) {
  example.addEventListener('click', () => {
    example.form.elements.order.value = '100245';
    example.form.elements.message.value =
      'Hi, my payment for order 100245 failed but my card 4111 1111 1111 1111 was ' +
      'charged twice. Please reply to priya.n@example.com or call +91 98765 43210.';
  });
}
