// Global variables for Fail2ban UI
"use strict";

var currentJailForConfig = null;
var serversCache = [];
var currentServerId = null;
var currentServer = null;
var latestSummary = null;
var latestSummaryServerId = null;
var latestSummaryError = null;
var latestBanEvents = [];
var banEventsLoading = false;
var banEventsTotal = null;
var banEventsHasMore = false;
var latestBanInsights = {
  totals: { overall: 0, today: 0, week: 0 },
  countries: [],
  recurring: [],
  recurringTotal: 0
};
var latestServerInsights = null;
var banEventsFilterText = '';
var banEventsFilterCountry = 'all';
var banEventsFilterServer = 'all';
var banEventsCountryOptions = null;
var banEventsFilterDebounce = null;
var banEventsRequestToken = 0;
var banEventsDimTimer = null;
var BAN_EVENTS_PAGE_SIZE = 50;
var BAN_EVENTS_SEARCH_COUNT_CAP = 5000;
var BAN_EVENTS_MAX_LOADED = 1000;
var RECURRING_IPS_LIMIT = 1000;
var isBanEventsLoadingMore = false;
var bannedIPsFilterText = '';
var bannedIPsFilterDebounce = null;
var isBannedSearchLoading = false;
var bannedSearchRequestToken = 0;
var bannedSearchDimTimer = null;
var manualBlockState = { expanded: false, jail: '', ip: '' };
var jailBannedState = {};
var JAIL_BANNED_PAGE_SIZE = 5;
var JAIL_BANNED_MORE_SIZE = 50;
var JAIL_BANNED_MAX_LIMIT = 1000;
var JAIL_BANNED_ERROR_RETRY_MS = 30000;
var SEARCH_DELAY_MS = 200;
var SEARCH_DIM_MS = 300;
var translations = {};
var sshKeysCache = null;
var isLOTRModeActive = false;
var jailLocalWarning = false;
