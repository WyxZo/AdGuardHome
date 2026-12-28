/**
 * /add_url request data
 */
export interface AddUrlRequest {
    /** Enable this subscription only for clients with parental control; not valid for allowlists. */
    parental?: boolean;
    name?: string;
    /** URL or an absolute path to the file containing filtering rules. */
    url?: string;
    whitelist?: boolean;
}
