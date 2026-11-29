#include "resolver.h"
#include <arpa/inet.h>

#define MAX_CNAME_DEPTH 5

void fetch_authority(rrs *into, rrs *rrs_from, question q) {
    question_footer soa_q_ftr = { .clazz = q.footer.clazz, .type = htons(6) }; 
    question soa_q = { .name = q.name, .footer = soa_q_ftr };
    rrs_lookup(rrs_from, soa_q, into);
}

answer query(rrs *rrs_from, question q) {
    rrs answers = {0};
    rrs additional = {0};
    rrs authority = {0};

    if (!rrs_has_domain(rrs_from, q.name)) {
        printf("NXDOMAIN\n");

        fetch_authority(&authority, rrs_from, q);
        answer a = { .answers = {0}, .additional = {0}, .authority = authority, .rcode = RCODE_NXDOMAIN };
        return a;
    }
    
    bool axfr = ntohs(q.footer.type) == 252;
    rrs_lookup(rrs_from, q, &answers);
    
    if (answers.count == 0) {
        printf("NO ANSWER\n");
        
        fetch_authority(&authority, rrs_from, q);
        answer a = { .answers = {0}, .additional = {0}, .authority = authority, .rcode = RCODE_NOERROR };
        return a;
    }

    if (!axfr) {
        // DNAME lowering
        rr last = answers.items[answers.count - 1];

        if (ntohs(last.footer.type) == 39) {
            strings lower_q_name = {0};
            da_append_many(&lower_q_name, q.name.items, q.name.count - last.cname.count);
            da_append_da(&lower_q_name, last.cname);

            // TODO: instead of doing it like this, give the stub CNAME first
            question lower = q;
            lower.name = lower_q_name;

            rrs_lookup(rrs_from, lower, &answers);
            last = answers.items[answers.count - 1];
            da_free(lower_q_name);
        }

        // CNAME lowering
        int depth = 0;
        
        while (ntohs(last.footer.type) == 5 && ++depth < MAX_CNAME_DEPTH) {
            int old_count = answers.count;
        
            question lower = q;
            lower.name = last.cname;
            
            rrs_lookup(rrs_from, lower, &answers);
            last = answers.items[answers.count - 1];
            
            if (old_count == answers.count) break;
        }
    
        // Additional section
        int checkpoint = answers.count;
        for (int i = 0; i < checkpoint; i++) {
            rr curr = answers.items[i];
            String_View rdata = curr.rdata;
            int skip_cnt = -1;
        
            // SRV record
            if (curr.footer.type == ntohs(33)) skip_cnt = 3;
        
            // MX record
            if (curr.footer.type == ntohs(15)) skip_cnt = 1;
        
            // not SRV or MX
            if (skip_cnt == -1) continue;
        
            sv_chop_left(&rdata, skip_cnt * 2);
        
            strings temp_da = {0};
            parse_name(&temp_da, &rdata);
        
            question_footer additional_q_ftr = { .clazz = q.footer.clazz, .type = htons(1) };
            question additional_q = { .name = temp_da, .footer = additional_q_ftr };
            rrs_lookup(rrs_from, additional_q, &additional);
            
            additional_q_ftr.type = ntohs(28);
            additional_q.footer = additional_q_ftr;
            rrs_lookup(rrs_from, additional_q, &additional);
        }
    } else {
        question_footer soa_q_ftr = { .clazz = q.footer.clazz, .type = htons(6) }; 
        question soa_q = { .name = q.name, .footer = soa_q_ftr };
        rrs_lookup(rrs_from, soa_q, &answers);
    }

    answer a = { .answers = answers, .additional = additional, .rcode = RCODE_NOERROR };
    printf("NOERROR (%lu answers, %lu additional)\n", answers.count, additional.count);
    return a;
}

bool is_wildcard_pattern(strings pattern) {
    return pattern.count > 0 && sv_eq(pattern.items[0], sv_from_cstr("*"));
}

bool name_match_wildcard(strings to_match, strings pattern) {
    if (is_wildcard_pattern(pattern)) return strings_eq_fromidx(to_match, pattern, 1);
    return strings_eq(to_match, pattern);
}

bool strings_endswith(strings to_match, strings suffix) {
    if (to_match.count < suffix.count) return false;

    for (size_t i = 0; i < suffix.count; i++) {
        size_t j = to_match.count - suffix.count + i;
        if (!sv_eq(to_match.items[j], suffix.items[i])) return false;
    }

    return true;
}

bool rrs_has_domain(rrs *rrs, strings name) {
    da_foreach(rr, curr, rrs) {
        if (name_match_wildcard(name, curr->name)) return true;
        if (ntohs(curr->footer.type) == 39 && strings_endswith(name, curr->name)) return true;
    }

    return false;
}

void rrs_lookup(rrs *rrs_from, question q, rrs *result) {
    // AXFR
    if (q.footer.type == htons(252)) {
        da_foreach(rr, curr, rrs_from) {
            if (!strings_endswith(curr->name, q.name)) continue;

            rr result_rr = *curr;
            strings dup = {0};
            strings_dup_shallow(&dup, curr->name);
            result_rr.name = dup;

            da_append(result, result_rr);
        }

        return;
    }

    int checkpoint = result->count;

    bool wildcard_allowed = true;
    bool soa = q.footer.type == htons(6);
    bool is_cnamable = ntohs(q.footer.type) != 5 && !soa;

    da_foreach(rr, curr, rrs_from) {
        if (q.footer.clazz != curr->footer.clazz) continue;

        uint16_t ftr_type = ntohs(curr->footer.type);
        bool soa_or_dname = soa || ftr_type == 39;

        if (soa_or_dname) {
            if (!strings_endswith(q.name, curr->name)) continue;
        } else {
            if (!name_match_wildcard(q.name, curr->name)) continue;

            bool was_wildcard = is_wildcard_pattern(curr->name);
            if (!wildcard_allowed && was_wildcard) continue;

            if (!was_wildcard) {
                if (wildcard_allowed) {
                    for (size_t j = checkpoint; j < result->count; j++) da_free(result->items[j].name);
                    result->count = checkpoint;
                }

                wildcard_allowed = false;
            }
        }

        if (q.footer.type != curr->footer.type && !(is_cnamable && (ftr_type == 5 || ftr_type == 39))) continue;
        rr result_rr = *curr;

        strings dup = {0};
        strings_dup_shallow(&dup, soa_or_dname ? curr->name : q.name);
        result_rr.name = dup;

        da_append(result, result_rr);
    }
}

void write_and_free_rr(String_Builder *dest, rr v) {
    write_rr(dest, v);
    da_free(v.name);
}
