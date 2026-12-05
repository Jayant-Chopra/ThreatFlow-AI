const express = require('express');
const { request: send } = require('node:https');
const axios = require('axios');
const { request } = require('undici');
const { copy } = require('./destination');

const app = express();
app.get('/outbound', (incoming, response) => {
  const destination = copy(incoming.query.destination);
  fetch(destination);
  const options = { hostname: incoming.query.host, headers: { label: incoming.query.label } };
  send(options);
  axios.post('/fixture', { value: incoming.body.value }, { baseURL: incoming.query.base });
  request(new URL(destination));
  if (destination.startsWith('https://example.invalid')) {
    fetch(destination);
  }
});
