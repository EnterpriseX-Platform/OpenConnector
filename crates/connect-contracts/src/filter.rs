//! Allowlisted filter AST: `eq`, `in`, `range`, `and`, `or` (spec §6).
//!
//! There is deliberately no raw-expression, SQL or URL variant. Field names are
//! validated identifiers and values are typed scalars, so adapters can only
//! build parameterized source requests from this tree.

use crate::error::ConnectError;
use crate::ids::FieldName;
use crate::value::Scalar;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_FILTER_DEPTH: usize = 8;
pub const MAX_FILTER_NODES: usize = 64;
pub const MAX_IN_VALUES: usize = 100;

/// The filter operators a capability may declare support for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilterOp {
    Eq,
    In,
    Range,
    And,
    Or,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Filter {
    Eq {
        field: FieldName,
        value: Scalar,
    },
    In {
        field: FieldName,
        values: Vec<Scalar>,
    },
    Range {
        field: FieldName,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gt: Option<Scalar>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gte: Option<Scalar>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lt: Option<Scalar>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lte: Option<Scalar>,
    },
    And {
        filters: Vec<Filter>,
    },
    Or {
        filters: Vec<Filter>,
    },
}

impl Filter {
    pub fn op(&self) -> FilterOp {
        match self {
            Filter::Eq { .. } => FilterOp::Eq,
            Filter::In { .. } => FilterOp::In,
            Filter::Range { .. } => FilterOp::Range,
            Filter::And { .. } => FilterOp::And,
            Filter::Or { .. } => FilterOp::Or,
        }
    }

    /// Structural validation: depth, node count, non-empty groups, bounded `in`.
    pub fn validate(&self) -> Result<(), ConnectError> {
        let mut nodes = 0;
        self.walk(1, &mut nodes)
    }

    fn walk(&self, depth: usize, nodes: &mut usize) -> Result<(), ConnectError> {
        *nodes += 1;
        if depth > MAX_FILTER_DEPTH {
            return Err(ConnectError::invalid_query(
                "filter_too_deep",
                "Filter nesting is too deep.",
            ));
        }
        if *nodes > MAX_FILTER_NODES {
            return Err(ConnectError::invalid_query(
                "filter_too_large",
                "Filter has too many conditions.",
            ));
        }
        match self {
            Filter::Eq { .. } => Ok(()),
            Filter::In { values, .. } => {
                if values.is_empty() || values.len() > MAX_IN_VALUES {
                    return Err(ConnectError::invalid_query(
                        "bad_in_list",
                        "`in` needs between 1 and 100 values.",
                    ));
                }
                Ok(())
            }
            Filter::Range {
                gt, gte, lt, lte, ..
            } => {
                if gt.is_none() && gte.is_none() && lt.is_none() && lte.is_none() {
                    return Err(ConnectError::invalid_query(
                        "empty_range",
                        "`range` needs at least one bound.",
                    ));
                }
                if (gt.is_some() && gte.is_some()) || (lt.is_some() && lte.is_some()) {
                    return Err(ConnectError::invalid_query(
                        "conflicting_bounds",
                        "Use only one of gt/gte and of lt/lte.",
                    ));
                }
                Ok(())
            }
            Filter::And { filters } | Filter::Or { filters } => {
                if filters.is_empty() {
                    return Err(ConnectError::invalid_query(
                        "empty_group",
                        "`and`/`or` need at least one child.",
                    ));
                }
                filters.iter().try_for_each(|f| f.walk(depth + 1, nodes))
            }
        }
    }

    /// Every field referenced anywhere in the tree. Policy must authorize each
    /// one, even if it is not in the projection.
    pub fn fields(&self) -> BTreeSet<&FieldName> {
        let mut out = BTreeSet::new();
        self.collect(&mut out, &mut |_| {});
        out
    }

    /// Every operator used in the tree.
    pub fn ops(&self) -> BTreeSet<FilterOp> {
        let mut ops = BTreeSet::new();
        self.collect(&mut BTreeSet::new(), &mut |f| {
            ops.insert(f.op());
        });
        ops
    }

    /// Leaf scalars with the field they constrain.
    pub fn leaves(&self) -> Vec<(&FieldName, &Scalar)> {
        let mut out = Vec::new();
        self.leaves_into(&mut out);
        out
    }

    fn leaves_into<'a>(&'a self, out: &mut Vec<(&'a FieldName, &'a Scalar)>) {
        match self {
            Filter::Eq { field, value } => out.push((field, value)),
            Filter::In { field, values } => out.extend(values.iter().map(|v| (field, v))),
            Filter::Range {
                field,
                gt,
                gte,
                lt,
                lte,
            } => out.extend([gt, gte, lt, lte].into_iter().flatten().map(|v| (field, v))),
            Filter::And { filters } | Filter::Or { filters } => {
                filters.iter().for_each(|f| f.leaves_into(out))
            }
        }
    }

    fn collect<'a>(&'a self, fields: &mut BTreeSet<&'a FieldName>, visit: &mut dyn FnMut(&Filter)) {
        visit(self);
        match self {
            Filter::Eq { field, .. } | Filter::In { field, .. } | Filter::Range { field, .. } => {
                fields.insert(field);
            }
            Filter::And { filters } | Filter::Or { filters } => {
                filters.iter().for_each(|f| f.collect(fields, visit))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(j: &str) -> Result<Filter, serde_json::Error> {
        serde_json::from_str(j)
    }

    #[test]
    fn spec_eq_example_parses() {
        let f = parse(r#"{"field":"payment_status","op":"eq","value":"open"}"#).unwrap();
        assert_eq!(f.op(), FilterOp::Eq);
        assert!(f.validate().is_ok());
    }

    #[test]
    fn unknown_operator_is_rejected_at_parse() {
        assert!(parse(r#"{"field":"a","op":"like","value":"x%"}"#).is_err());
        assert!(parse(r#"{"op":"raw","sql":"1=1"}"#).is_err());
        assert!(parse(r#"{"field":"a","op":"eq","value":"x","extra":1}"#).is_err());
    }

    #[test]
    fn nested_fields_and_ops_are_collected() {
        let f = parse(
            r#"{"op":"and","filters":[
                {"field":"a","op":"eq","value":"x"},
                {"op":"or","filters":[
                    {"field":"b","op":"in","values":["1","2"]},
                    {"field":"c","op":"range","gte":"2026-01-01"}]}]}"#,
        )
        .unwrap();
        let names: Vec<&str> = f.fields().iter().map(|n| n.as_str()).collect();
        assert_eq!(names, ["a", "b", "c"]);
        assert_eq!(f.ops().len(), 5); // and, or, in, range + eq via leaves
        assert_eq!(f.leaves().len(), 4);
    }

    #[test]
    fn structural_limits() {
        assert!(parse(r#"{"op":"and","filters":[]}"#)
            .unwrap()
            .validate()
            .is_err());
        assert!(parse(r#"{"field":"a","op":"in","values":[]}"#)
            .unwrap()
            .validate()
            .is_err());
        assert!(parse(r#"{"field":"a","op":"range"}"#)
            .unwrap()
            .validate()
            .is_err());
        assert!(parse(r#"{"field":"a","op":"range","gt":"1","gte":"1"}"#)
            .unwrap()
            .validate()
            .is_err());

        let mut f = Filter::Eq {
            field: FieldName::new("a").unwrap(),
            value: "x".into(),
        };
        for _ in 0..MAX_FILTER_DEPTH {
            f = Filter::And { filters: vec![f] };
        }
        assert_eq!(f.validate().unwrap_err().code, "filter_too_deep");

        let wide = Filter::Or {
            filters: (0..MAX_FILTER_NODES)
                .map(|_| Filter::Eq {
                    field: FieldName::new("a").unwrap(),
                    value: "x".into(),
                })
                .collect(),
        };
        assert_eq!(wide.validate().unwrap_err().code, "filter_too_large");
    }
}
