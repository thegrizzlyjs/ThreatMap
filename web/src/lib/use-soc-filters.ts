import { useEffect, useState } from 'preact/hooks';
import { $socFilters, type SocFilterState } from './filterStore';

/**
 * Abonnement Preact minimaliste au store partagé Nano Stores.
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
