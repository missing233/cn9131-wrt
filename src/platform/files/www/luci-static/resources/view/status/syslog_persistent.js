'use strict';
'require view';
'require fs';
'require poll';
'require rpc';
'require ui';

// System Log with an optional "include earlier persisted records" switch. Same page and filters as
// stock status/syslog.js, which stays untouched (menu.d only points the entry here). Persisted
// records are merged by time with the live buffer.
var callRead = rpc.declare({ object: 'logkeep', method: 'read', params: [ 'tail' ], expect: { '': {} } });
var callStatus = rpc.declare({ object: 'logkeep', method: 'status', expect: { '': {} } });
var callClear = rpc.declare({ object: 'logkeep', method: 'clear', expect: { '': {} } });

var MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

function lineTime(line) {
	var m = /^\w{3} (\w{3}) +(\d+) (\d+):(\d+):(\d+) (\d{4}) /.exec(line);
	return m ? new Date(+m[6], MONTHS[m[1]], +m[2], +m[3], +m[4], +m[5]).getTime() : NaN;
}

// Insert persisted-only lines into the live buffer by time; lines without a parsable time follow their predecessor.
function mergeLogs(live, kept) {
	var have = {}, rows = [], last = 0, n = 0;

	live.forEach(function(l) { have[l] = true; });
	kept.filter(function(l) { return !have[l]; }).concat(live).forEach(function(l) {
		var t = lineTime(l);
		if (isNaN(t)) t = last;
		last = t;
		rows.push({ t: t, n: n++, l: l });
	});
	rows.sort(function(a, b) { return (a.t - b.t) || (a.n - b.n); });
	return rows.map(function(r) { return r.l; });
}

return view.extend({
	logFacilityFilter: 'any',
	invertLogFacilitySearch: false,
	logSeverityFilter: 'any',
	invertLogseveritySearch: false,
	logTextFilter: '',
	invertLogTextSearch: false,
	includePersisted: false,

	facilities: [
		[ 'any', '', _('Any') ], [ '0', 'kern', _('Kernel') ], [ '1', 'user', _('User') ], [ '2', 'mail', _('Mail') ],
		[ '3', 'daemon', _('Daemon') ], [ '4', 'auth', _('Auth') ], [ '5', 'syslog', _('Syslog') ], [ '6', 'lpr', _('LPR') ],
		[ '7', 'news', _('News') ], [ '8', 'uucp', _('UUCP') ], [ '9', 'cron', _('Cron') ], [ '10', 'authpriv', _('Auth Priv') ],
		[ '11', 'ftp', _('FTP') ], [ '12', 'ntp', _('NTP') ], [ '13', 'security', _('Log audit') ], [ '14', 'console', _('Log alert') ],
		[ '15', 'cron', _('Scheduling daemon') ], [ '16', 'local0', _('Local 0') ], [ '17', 'local1', _('Local 1') ],
		[ '18', 'local2', _('Local 2') ], [ '19', 'local3', _('Local 3') ], [ '20', 'local4', _('Local 4') ],
		[ '21', 'local5', _('Local 5') ], [ '22', 'local6', _('Local 6') ], [ '23', 'local7', _('Local 7') ]
	],

	severity: [
		[ 'any', '', _('Any') ], [ '0', 'emerg', _('Emergency') ], [ '1', 'alert', _('Alert') ], [ '2', 'crit', _('Critical') ],
		[ '3', 'err', _('Error') ], [ '4', 'warn', _('Warning') ], [ '5', 'notice', _('Notice') ], [ '6', 'info', _('Info') ],
		[ '7', 'debug', _('Debug') ]
	],

	retrieveLog: async function() {
		var self = this;

		return Promise.all([
			L.resolveDefault(fs.stat('/usr/libexec/syslog-wrapper'), null),
			self.includePersisted ? L.resolveDefault(callRead(5000), {}) : Promise.resolve({})
		]).then(function(res) {
			var wrapper = res[0] && res[0].path;

			return fs.exec_direct(wrapper).then(function(logdata) {
				var lines = logdata.trim().split(/\n/);

				if (self.includePersisted && L.isObject(res[1]) && Array.isArray(res[1].lines))
					lines = mergeLogs(lines, res[1].lines);

				var fac = self.facilities.filter(function(f) { return f[0] == self.logFacilityFilter; })[0];

				lines = lines.filter(function(line) {
					var m = / (\w+)\.(\w+) /.exec(line.substring(0, 80)),
					    facMatch = self.logFacilityFilter == 'any' || (m && fac && m[1] == fac[1]),
					    sevMatch = self.logSeverityFilter == 'any' || (m && m[2] == self.logSeverityFilter),
					    txtMatch = line.indexOf(self.logTextFilter) >= 0;

					if (self.logFacilityFilter != 'any' && !!facMatch == self.invertLogFacilitySearch) return false;
					if (self.logSeverityFilter != 'any' && !!sevMatch == self.invertLogseveritySearch) return false;
					return !!txtMatch != self.invertLogTextSearch;
				});

				return { value: lines.join('\n'), rows: lines.length + 1 };
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, _('Unable to load log data: ' + err.message)));
				return { value: '', rows: 0 };
			});
		});
	},

	pollLog: async function() {
		var element = document.getElementById('syslog');

		if (element) {
			var log = await this.retrieveLog();
			element.value = log.value;
			element.rows = log.rows;
		}
	},

	refresh: function() {
		return this.retrieveLog().then(function(log) {
			var element = document.getElementById('syslog');

			if (element) {
				element.value = log.value;
				element.rows = log.rows;
			}
		});
	},

	load: async function() {
		poll.add(this.pollLog.bind(this));
		return Promise.all([
			this.retrieveLog(),
			L.resolveDefault(callStatus(), {})
		]);
	},

	render: function(data) {
		var loglines = data[0],
		    st = data[1],
		    self = this;

		var scrollDownButton = E('button', { 'id': 'scrollDownButton', 'class': 'cbi-button cbi-button-neutral' },
			_('Scroll to tail', 'scroll to bottom (the tail) of the log file'));
		var scrollUpButton = E('button', { 'id': 'scrollUpButton', 'class': 'cbi-button cbi-button-neutral' },
			_('Scroll to head', 'scroll to top (the head) of the log file'));
		scrollDownButton.addEventListener('click', function() { scrollUpButton.scrollIntoView(); });
		scrollUpButton.addEventListener('click', function() { scrollDownButton.scrollIntoView(); });

		var facilityInvert = E('input', { 'id': 'invertLogFacilitySearch', 'type': 'checkbox', 'class': 'cbi-input-checkbox' });
		var facilitySelect = E('select', { 'id': 'logFacilitySelect', 'class': 'cbi-input-select', 'style': 'margin-bottom:10px' },
			this.facilities.map(function(f) { return E('option', { value: f[0] }, f[2]); }));
		var severityInvert = E('input', { 'id': 'invertLogseveritySearch', 'type': 'checkbox', 'class': 'cbi-input-checkbox' });
		var severitySelect = E('select', { 'id': 'logSeveritySelect', 'class': 'cbi-input-select' },
			this.severity.map(function(s) { return E('option', { value: s[1] || 'any' }, s[2]); }));
		var filterTextInvert = E('input', { 'id': 'invertLogTextSearch', 'type': 'checkbox', 'class': 'cbi-input-checkbox' });
		var filterTextInput = E('input', { 'id': 'logTextFilter', 'class': 'cbi-input-text' });
		var persistedToggle = E('input', { 'id': 'includePersisted', 'type': 'checkbox', 'class': 'cbi-input-checkbox' });

		function handleLogFilterChange() {
			self.logFacilityFilter = facilitySelect.value;
			self.invertLogFacilitySearch = facilityInvert.checked;
			self.logSeverityFilter = severitySelect.value;
			self.invertLogseveritySearch = severityInvert.checked;
			self.logTextFilter = filterTextInput.value;
			self.invertLogTextSearch = filterTextInvert.checked;
			self.includePersisted = persistedToggle.checked;
			self.refresh();
		}

		[ facilitySelect, facilityInvert, severitySelect, severityInvert, filterTextInvert, persistedToggle ].forEach(function(el) {
			el.addEventListener('change', handleLogFilterChange);
		});
		filterTextInput.addEventListener('input', handleLogFilterChange);

		var clearButton = E('button', {
			'class': 'cbi-button cbi-button-negative',
			'click': ui.createHandlerFn(this, function() {
				if (!confirm(_('Delete the saved log? The live log is not affected.')))
					return;

				return callClear().then(function() {
					ui.addNotification(null, E('p', _('Saved log deleted.')), 'info');
					return self.refresh();
				}).catch(function(e) {
					ui.addNotification(null, E('p', _('Saved log deletion failed: %s').format(e.message)));
				});
			})
		}, _('Delete saved log'));

		var note = (st && st.dir)
			? _('Device service logs at level %s and above are kept in %s, up to %d KiB.').format(st.level, st.dir, st.max_kb)
			: _('Log saving: not running');

		return E([], [
			E('h2', {}, [ _('System Log') ]),
			E('div', { 'id': 'content_syslog' }, [
				E('div', { 'style': 'margin-bottom:10px' }, [
					E('label', { 'for': 'invertLogFacilitySearch', 'style': 'margin-right:5px' }, _('Not')), facilityInvert,
					E('label', { 'for': 'logFacilitySelect', 'style': 'margin: 0 5px' }, _('facility:')), facilitySelect,
					E('label', { 'for': 'invertLogseveritySearch', 'style': 'margin: 0 5px' }, _('Not')), severityInvert,
					E('label', { 'for': 'logSeveritySelect', 'style': 'margin: 0 5px' }, _('severity:')), severitySelect
				]),
				E('div', { 'style': 'margin-bottom:10px' }, [
					E('label', { 'for': 'invertLogTextSearch', 'style': 'margin-right:5px' }, _('Not')), filterTextInvert,
					E('label', { 'for': 'logTextFilter', 'style': 'margin: 0 5px' }, _('including:')), filterTextInput
				]),
				E('div', { 'style': 'margin-bottom:10px' }, [
					persistedToggle,
					E('label', { 'for': 'includePersisted', 'style': 'margin: 0 10px 0 5px' }, _('Include saved log')),
					clearButton,
					E('div', { 'class': 'cbi-value-description', 'style': 'margin-top:4px' }, note)
				]),
				E('div', { 'style': 'padding-bottom: 20px' }, [ scrollDownButton ]),
				E('textarea', { 'id': 'syslog', 'style': 'font-size:12px', 'readonly': 'readonly', 'wrap': 'off', 'rows': loglines.rows }, [ loglines.value ]),
				E('div', { 'style': 'padding-bottom: 20px' }, [ scrollUpButton ])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
