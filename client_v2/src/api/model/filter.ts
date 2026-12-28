/**
 * Filter subscription info
 */
export interface Filter {
    /** Whether this subscription is enabled only for clients with parental control. */
    parental?: boolean;
    enabled: boolean;
    id: number;
    last_updated?: string;
    name: string;
    rules_count: number;
    url: string;
}
