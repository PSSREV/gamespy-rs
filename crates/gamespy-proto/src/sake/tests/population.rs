//! Synthetic application policy, deliberately not a generic SQL/ranking engine.
use super::queries::request;
use crate::sake::*;

fn population(common: &QueryCommon) -> Vec<(u32, i32)> {
    assert_eq!(common.table_id, "scores");
    let mut rows = vec![(1, 40), (2, 30), (3, 30), (4, 20), (5, 0)];
    match common.filter.as_deref() {
        Some("score > 0") => rows.retain(|(_, score)| *score > 0),
        Some("score > 100") => rows.clear(),
        _ => panic!("unsupported synthetic query"),
    }
    // This fixture chooses owner ascending for ties; it is not a client rule.
    rows.sort_by_key(|&(owner, score)| (std::cmp::Reverse(score), owner));
    rows
}

fn search(query: &SearchQuery) -> Vec<(u32, i32)> {
    assert_eq!(query.sort.as_deref(), Some("score desc"));
    let mut rows = population(&query.common);
    if let Some(owners) = &query.owner_ids
        && !owners.is_empty()
    {
        rows.retain(|(owner, _)| owners.contains(owner));
    }
    let offset = if query.target_filter.as_deref() == Some("ownerid = 3") {
        let Some(index) = rows.iter().position(|&(owner, _)| owner == 3) else {
            return vec![];
        };
        index.saturating_sub(query.surrounding.unwrap_or(0) as usize)
    } else {
        query.offset.unwrap_or(0) as usize
    };
    rows.into_iter()
        .skip(offset)
        .take(query.max.unwrap_or(10) as usize)
        .collect()
}

#[test]
fn target_window_keeps_neighbors_while_owner_list_restricts_population() {
    let controls = "<filter>score &gt; 0</filter><sort>score desc</sort><targetfilter>ownerid = 3</targetfilter><surrounding>1</surrounding><max>3</max>";
    let query = parse_search_strict(&request("SearchForRecords", controls)).unwrap();
    assert_eq!(search(&query), vec![(2, 30), (3, 30), (4, 20)]);
    let restricted = parse_search_strict(&request(
        "SearchForRecords",
        &format!("{controls}<ownerids><int>3</int></ownerids>"),
    ))
    .unwrap();
    assert_eq!(search(&restricted), vec![(3, 30)]);
}

#[test]
fn count_and_search_share_population_including_zero_rows() {
    for filter in ["score &gt; 0", "score &gt; 100"] {
        let controls = format!("<filter>{filter}</filter>");
        let count = parse_count(&request("GetRecordCount", &controls)).unwrap();
        let query = parse_search_strict(&request(
            "SearchForRecords",
            &format!("{controls}<sort>score desc</sort>"),
        ))
        .unwrap();
        let rows = search(&query);
        assert_eq!(population(&count.common).len(), rows.len());
        assert!(
            build_count_response(rows.len() as u32)
                .unwrap()
                .contains("Success")
        );
        assert!(
            build_search_response(0, &vec![vec![]; rows.len()])
                .unwrap()
                .contains("Success")
        );
    }
}
