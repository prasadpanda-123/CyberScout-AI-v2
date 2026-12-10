export type FeedItemKind = 'event' | 'opportunity' | 'resource';

export interface FeedSummaryItem {
  oppId: string;
  title: string;
  category: string;
  opportunityKind?: FeedItemKind;
  verifiedFreeState?: string;
}

export interface FeedFilterOptions {
  includeResources?: boolean;
  kinds?: readonly FeedItemKind[];
  categories?: readonly string[];
}

export const DEFAULT_FEED_FILTER: Required<Pick<FeedFilterOptions, 'includeResources'>> = {
  includeResources: false,
};

export function isResourceFeedItem(item: Pick<FeedSummaryItem, 'category' | 'opportunityKind'>): boolean {
  return item.category === 'resource' || item.opportunityKind === 'resource';
}

/**
 * Filter feed snapshot items: excludes 'resource' items from the default opportunity feed
 * unless explicitly requested via includeResources or resource kind/category filters.
 */
export function filterFeedItems<T extends FeedSummaryItem>(
  items: readonly T[],
  options: FeedFilterOptions = {}
): T[] {
  const wantsResources =
    Boolean(options.includeResources) ||
    Boolean(options.kinds?.includes('resource')) ||
    Boolean(options.categories?.includes('resource'));

  return items.filter((item) => {
    const isResource = isResourceFeedItem(item);
    if (isResource && !wantsResources) {
      return false;
    }
    if (options.kinds && options.kinds.length > 0) {
      const itemKind: FeedItemKind = item.opportunityKind ?? (isResource ? 'resource' : 'opportunity');
      if (!options.kinds.includes(itemKind)) {
        return false;
      }
    }
    if (options.categories && options.categories.length > 0) {
      if (!options.categories.includes(item.category)) {
        return false;
      }
    }
    return true;
  });
}
