const express = require('express');

const app = express();
app.get('/continue', (request, response) => {
  const destination = request.query.next;
  if (destination === '/account') {
    response.redirect(303, destination);
    return;
  }
  response.redirect('/home');
  const unrelated = { redirect(value) { return value; } };
  unrelated.redirect(destination);
  {
    const response = unrelated;
    response.redirect(destination);
  }
});

function notRegistered(request, response) {
  response.redirect(request.query.next);
}
