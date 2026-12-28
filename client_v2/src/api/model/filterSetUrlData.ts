/**
 * Filter update data
 */
export interface FilterSetUrlData {
    /** Set parental-only filtering; omission preserves the current value. */
    parental?: boolean;
    enabled: boolean;
    name: string;
    url: string;
}
