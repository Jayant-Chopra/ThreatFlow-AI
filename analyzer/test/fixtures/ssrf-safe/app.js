const express = require('express');
const { request } = require('node:https');
const axios = require('axios');

const app = express();
app.get('/outbound', (incoming, response) => {
  const endpoint = incoming.query.preview === 'yes'
    ? 'https://preview.example.invalid/fixture' : 'https://main.example.invalid/fixture';
  const config = { url: endpoint, data: incoming.body.value, params: { label: incoming.query.label } };
  axios.request(config);
  fetch(endpoint, { headers: { label: incoming.query.label } });
  request({ hostname: 'example.invalid', headers: { label: incoming.query.label } });
  const local = { request(value) { return value; } };
  local.request(incoming.query.destination);
  {
    const fetch = (value) => value;
    fetch(incoming.query.destination);
  }
  unknownClient.request(incoming.query.destination);
});
