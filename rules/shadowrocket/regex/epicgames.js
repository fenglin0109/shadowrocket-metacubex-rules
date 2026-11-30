// Generated from hostname rules.
var expressions = ["^cdn\\d-epicgames-\\d+\\.file\\.myqcloud\\.com$", "^epicgames-download\\d-\\d+\\.file\\.myqcloud\\.com$"];
var request = typeof $request === 'object' && $request ? $request : {};
var host = request.hostname || request.host || '';
var valid = typeof host === 'string' && host.length > 0 && host.length <= 253
  && !/[^A-Za-z0-9_.-]/.test(host);
var matched = valid && expressions.some(function (pattern) {
  return new RegExp(pattern, "").test(host);
});
$done({matched: matched});
