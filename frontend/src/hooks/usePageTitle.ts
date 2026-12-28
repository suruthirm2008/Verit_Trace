import { useEffect } from 'react';

const APP_SUFFIX = 'Evidence-Grounded AI Digital Forensics';

export function usePageTitle(title: string) {
  useEffect(() => {
    document.title = `${title} | ${APP_SUFFIX}`;
  }, [title]);
}
