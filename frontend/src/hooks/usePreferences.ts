import { useEffect, useState } from 'react';

export interface UiPreferences {
  tableDensity: 'comfortable' | 'compact';
  timestampDisplay: 'utc' | 'local_with_utc';
  defaultCaseFilter: 'all' | 'active' | 'closed' | 'archived';
}

const STORAGE_KEY = 'egadf.stage0.preferences';

const DEFAULT_PREFERENCES: UiPreferences = {
  tableDensity: 'comfortable',
  timestampDisplay: 'utc',
  defaultCaseFilter: 'all',
};

function readPreferences(): UiPreferences {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_PREFERENCES;
    const parsed = JSON.parse(raw) as Partial<UiPreferences>;
    return {
      tableDensity: parsed.tableDensity === 'compact' ? 'compact' : 'comfortable',
      timestampDisplay: parsed.timestampDisplay === 'local_with_utc' ? 'local_with_utc' : 'utc',
      defaultCaseFilter:
        parsed.defaultCaseFilter === 'active' ||
        parsed.defaultCaseFilter === 'closed' ||
        parsed.defaultCaseFilter === 'archived'
          ? parsed.defaultCaseFilter
          : 'all',
    };
  } catch {
    return DEFAULT_PREFERENCES;
  }
}

export function usePreferences() {
  const [preferences, setPreferences] = useState<UiPreferences>(() => readPreferences());

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(preferences));
    } catch {
      // Ignore storage quota or restricted-mode errors
    }
  }, [preferences]);

  const updatePreference = <K extends keyof UiPreferences>(key: K, value: UiPreferences[K]) => {
    setPreferences((prev) => ({ ...prev, [key]: value }));
  };

  const resetPreferences = () => setPreferences(DEFAULT_PREFERENCES);

  return { preferences, updatePreference, resetPreferences };
}
