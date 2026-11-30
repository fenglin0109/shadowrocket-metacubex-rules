// Generated from hostname rules.
var expressions = ["^chatgpt-async-webps-prod-\\S+-\\d+\\.webpubsub\\.azure\\.com$"];
var request = typeof $request === 'object' && $request ? $request : {};
var host = request.hostname || request.host || '';
var valid = typeof host === 'string' && host.length > 0 && host.length <= 253
  && !/[^A-Za-z0-9_.-]/.test(host);
var matched = valid && expressions.some(function (pattern) {
  return new RegExp(pattern, "i").test(host);
});
$done({matched: matched});
