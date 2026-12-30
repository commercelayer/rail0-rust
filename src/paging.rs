use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};

use crate::error::{invalid, Rail0Error, Result};
use crate::http::HttpClient;

/// Every row of a collection, read by cursor a page at a time. From a `list_all`.
///
/// ```no_run
/// # async fn run(client: rail0::Rail0Client) -> rail0::Result<()> {
/// let mut payments = client.payments.list_all(&Default::default())?;
/// while let Some(payment) = payments.next().await? {
///     println!("{} {}", payment.rail0_id, payment.status);
/// }
/// # Ok(())
/// # }
/// ```
pub struct Pager<T> {
    http: Arc<HttpClient>,
    route: &'static str,
    /// With the cursor of the next page in `after`.
    filters: Value,
    rows: VecDeque<T>,
    seen: HashSet<String>,
    /// The last page named a cursor already followed: the walk would never end.
    looped: bool,
    done: bool,
}

impl<T: DeserializeOwned> Pager<T> {
    /// `start` is the cursor of the first page when the filters carry none.
    pub(crate) fn new(
        http: Arc<HttpClient>,
        route: &'static str,
        filters: &impl Serialize,
        start: Option<&str>,
    ) -> Result<Self> {
        let mut filters = serde_json::to_value(filters)?;
        if filters.get("page").is_some_and(|page| !page.is_null()) {
            return invalid("list_all reads by cursor: it takes no page");
        }
        if filters["after"].is_null() {
            filters["after"] = json!(start);
        }
        let seen = filters["after"].as_str().map(str::to_owned);
        Ok(Self {
            http,
            route,
            filters,
            rows: VecDeque::new(),
            seen: seen.into_iter().collect(),
            looped: false,
            done: false,
        })
    }

    /// The next row, `None` after the last. A page is read when its first row is asked for.
    ///
    /// After an error the page was not taken: calling again reads it again.
    pub async fn next(&mut self) -> Result<Option<T>> {
        loop {
            if let Some(row) = self.rows.pop_front() {
                return Ok(Some(row));
            }
            if self.done {
                return Ok(None);
            }
            if self.looped {
                self.done = true;
                return Err(Rail0Error::UnexpectedResponse {
                    status: 200,
                    method: Method::GET.to_string(),
                    path: self.route.to_owned(),
                    problem: "the same cursor came back twice".into(),
                });
            }
            let page = self.http.list(self.route, &self.filters).await?;
            self.rows = page.data.into();
            match page.meta.next_cursor {
                Some(cursor) => {
                    self.looped = !self.seen.insert(cursor.clone());
                    self.filters["after"] = json!(cursor);
                }
                None => self.done = true,
            }
        }
    }
}
