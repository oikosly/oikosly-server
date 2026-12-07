-- Calendar links (iCal/webcal) a parent adds, and the copies of their events.
-- The server also makes these on its own if they're missing.
CREATE TABLE IF NOT EXISTS calendar_feeds (
  id TEXT PRIMARY KEY, household_id TEXT NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL, who TEXT NOT NULL DEFAULT '[]',
  created_by TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')),
  fetched_at INTEGER NOT NULL DEFAULT 0, ok_at INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT '',
  event_count INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS calendar_feeds_hh ON calendar_feeds(household_id);
CREATE TABLE IF NOT EXISTS feed_events (
  id TEXT PRIMARY KEY, feed_id TEXT NOT NULL, household_id TEXT NOT NULL, title TEXT NOT NULL,
  start_utc TEXT NOT NULL, end_utc TEXT, all_day INTEGER NOT NULL DEFAULT 0, location TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '', is_private INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS feed_events_hh ON feed_events(household_id, start_utc);
CREATE INDEX IF NOT EXISTS feed_events_feed ON feed_events(feed_id);
