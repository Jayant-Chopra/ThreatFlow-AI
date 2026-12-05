const express = require('express');
const { search, display } = require('./controllers');

const app = express();
app.get('/search', search);
app.post('/display', display);
