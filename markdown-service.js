const { marked } = require('marked');
const sanitizeHtml = require('sanitize-html');

function renderSafeMarkdown(markdown) {
  return sanitizeHtml(marked.parse(String(markdown)), {
    allowedTags: sanitizeHtml.defaults.allowedTags.concat(['img']),
    allowedAttributes: { a: ['href', 'title'], img: ['src', 'alt', 'title'] },
    allowedSchemes: ['https'],
    allowProtocolRelative: false,
  });
}

module.exports = { renderSafeMarkdown };
