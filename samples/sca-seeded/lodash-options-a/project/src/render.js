const _ = require('lodash');
const templateOptions = require('./template-options.js');

function renderGreeting(preferences) {
  const render = _.template('Welcome!', templateOptions(preferences));
  return render({});
}

module.exports = { renderGreeting };
