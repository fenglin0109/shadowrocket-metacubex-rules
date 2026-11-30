// Generated from hostname rules.
var expressions = ["(^|\\.)[1-9]+aipai\\.(com|net)$", "(^|\\.)[1-9]+zipai\\.(com|net)$", "(^|\\.)[a-z][1-9][0-9][a-z]\\.com$", "(^|\\.)fi11sm([0-9]+)?\\.com$", "(^|\\.)gossipfuli[0-9]{3,4}\\.xyz$", "(^|\\.)javdb\\d+\\.com$", "(^|\\.)jiuse[0-9]{1,3}\\.com$", "(^|\\.)llyysp[0-9]{4}\\.top$", "(^|\\.)luchuxue([0-9]{0,5})\\.buzz$", "(^|\\.)uu[a-z][1-9][0-9]?\\.com$", "(^|\\.)xv[0-9]{4}\\.top$", "(^|\\.)zayy([0-9]{0,3})?\\.xyz$", "(^|\\.)zy[0-9]{4}\\.top$"];
var request = typeof $request === 'object' && $request ? $request : {};
var host = request.hostname || request.host || '';
var valid = typeof host === 'string' && host.length > 0 && host.length <= 253
  && !/[^A-Za-z0-9_.-]/.test(host);
var matched = valid && expressions.some(function (pattern) {
  return new RegExp(pattern, "").test(host);
});
$done({matched: matched});
