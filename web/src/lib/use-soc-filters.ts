import { useEffect, useState } from 'preact/hooks';
import { $socFilters, type SocFilterState } from './soc-store';

/**
 * Abonnement Preact minimaliste au micro-store SOC sans dépendance externe.
 */
export function useSocFilters(): SocFilterState {
  const [filters, setFilters] = useState<SocFilterState>(() => $socFilters.get());

  useEffect(() => {
    return $socFilters.subscribe((next) => {
      setFilters(next);
    });
  }, []);

  return filters;
}
