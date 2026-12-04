//! The public address book of derivation version 2, kept apart from the pq2 book of version 1.
//! The issuing, recovery and gap rules of pq2 apply to each template's two chains separately.
use crate::keys_v2::Template;
use crate::pq2::{ChainBook, Lineage, Version, GAP_LIMIT};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const FILE_VERSION: u32 = 1;
pub const TEMPLATES: [Template; 3] = [Template::C0Pq2, Template::E4Hybrid3, Template::E2Pq2];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateBook {
    /// Receiving, then change.
    pub chains: [ChainBook; 2],
    /// The tip each chain's last complete recovery scan covered.
    pub scanned_height: [u32; 2],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Book {
    pub version: u32,
    /// The version 2 c0-pq2 receiving address at index 0.
    pub wallet: String,
    templates: BTreeMap<String, TemplateBook>,
    pub scan_needed: bool,
    pub scan_revision: u64,
    pub e2pq2: bool,
    pub lineages: Vec<Lineage>,
}

impl Book {
    /// New words have no addresses to recover from another copy of the wallet.
    pub fn new(wallet: &str, made_here: bool) -> Book {
        Book {
            version: FILE_VERSION,
            wallet: wallet.to_string(),
            templates: TEMPLATES.into_iter().map(|t| (t.name().to_string(), TemplateBook::default())).collect(),
            scan_needed: !made_here,
            scan_revision: 0,
            e2pq2: false,
            lineages: Vec::new(),
        }
    }

    pub fn template(&self, template: Template) -> &TemplateBook {
        &self.templates[template.name()]
    }

    pub fn template_mut(&mut self, template: Template) -> &mut TemplateBook {
        self.templates.get_mut(template.name()).expect("a valid book has all three templates")
    }

    /// A scan only clears the requirement if its revision is still the one it started with.
    pub fn require_scan(&mut self) {
        self.scan_needed = true;
        self.scan_revision = self.scan_revision.wrapping_add(1);
    }

    /// Records a payment permanently. If another copy may have issued more addresses, reserves a full
    /// gap past the payment and requires a scan of the extended range.
    pub fn record_use(&mut self, template: Template, chain: u32, index: u32, address: &str) -> bool {
        let c = &mut self.template_mut(template).chains[chain as usize];
        let new = c.mark_used(index, address);
        let top = index.saturating_add(GAP_LIMIT + 1);
        if !c.handed_out.contains(&index) && c.issued < top {
            c.issued = top;
            self.require_scan();
        }
        new
    }

    /// The position of a known address, including a reserved address whose text is in the book.
    pub fn find(&self, address: &str) -> Option<(Template, u32, u32)> {
        TEMPLATES.into_iter().find_map(|template| {
            self.templates.get(template.name())?.chains.iter().enumerate().find_map(|(c, book)| {
                book.addresses.iter().find(|(_, a)| a.as_str() == address).map(|(i, _)| (template, c as u32, *i))
            })
        })
    }

    pub fn lineage_of(&self, txid: &str) -> Option<&Lineage> {
        self.lineages.iter().find(|l| l.versions.iter().any(|v| v.txid == txid))
    }

    pub fn add_version(&mut self, root: &Version, version: Version) {
        if root.txid == version.txid {
            return;
        }
        match self.lineages.iter_mut().find(|l| l.versions.iter().any(|v| v.txid == root.txid)) {
            Some(l) => {
                if !l.versions.iter().any(|v| v.txid == version.txid) {
                    l.versions.push(version);
                }
            }
            None => self.lineages.push(Lineage { versions: vec![root.clone(), version] }),
        }
    }

    pub fn valid(&self) -> bool {
        self.version == FILE_VERSION
            && self.templates.len() == TEMPLATES.len()
            && TEMPLATES.into_iter().all(|t| {
                self.templates.get(t.name()).is_some_and(|book| {
                    book.chains.iter().all(|c| {
                        c.handed_out.iter().chain(&c.used).chain(c.addresses.keys()).chain(c.checked.keys()).all(|i| *i < c.issued)
                    })
                })
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq2::{Version, WIDER_SCAN};
    use serde_json::json;

    fn addr(template: Template, chain: u32, index: u32) -> String {
        format!("{}-{chain}-{index}", template.name())
    }

    #[test]
    fn rebuild_lineages_find_any_version_and_keep_each_txid_once() {
        let mut book = Book::new("wallet", true);
        let version = |txid: &str| Version { txid: txid.into(), inputs: vec!["anchor:0".into()] };
        let first = version("first");
        let second = version("second");
        let third = version("third");
        assert!(book.lineage_of(&first.txid).is_none());
        book.add_version(&first, first.clone());
        assert!(book.lineages.is_empty());
        book.add_version(&first, second.clone());
        book.add_version(&second, third.clone());
        book.add_version(&first, third.clone());
        let expected = vec![first, second, third];
        assert_eq!(book.lineages.len(), 1);
        for v in &expected {
            assert_eq!(book.lineage_of(&v.txid).unwrap().versions, expected);
        }
        let bytes = serde_json::to_vec(&book).unwrap();
        assert_eq!(serde_json::from_slice::<Book>(&bytes).unwrap(), book);
    }

    #[test]
    fn every_template_and_chain_issues_at_its_own_gap_limit() {
        let mut book = Book::new("wallet", true);
        for template in TEMPLATES {
            for chain in 0..2 {
                let c = &mut book.template_mut(template).chains[chain as usize];
                assert_eq!(c.next(), Some(0));
                assert!(!c.issue(1, &addr(template, chain, 1)));
                for i in 0..GAP_LIMIT {
                    assert_eq!(c.next(), Some(i));
                    assert!(c.issue(i, &addr(template, chain, i)));
                }
                assert_eq!(c.next(), None);
                assert!(!c.issue(GAP_LIMIT, &addr(template, chain, GAP_LIMIT)));
                assert!(book.record_use(template, chain, 7, &addr(template, chain, 7)));
                assert!(!book.record_use(template, chain, 7, &addr(template, chain, 7)));
                let c = &mut book.template_mut(template).chains[chain as usize];
                assert!(!c.issue(7, &addr(template, chain, 7)));
                assert_eq!(c.next(), Some(GAP_LIMIT));
                assert!(c.issue(GAP_LIMIT, &addr(template, chain, GAP_LIMIT)));
                assert_eq!(c.next(), None);
                assert_eq!(c.watched().len(), GAP_LIMIT as usize + 1);
            }
        }
        assert!(!book.scan_needed);
        assert_eq!(book.scan_revision, 0);
    }

    #[test]
    fn every_template_chain_reserves_a_full_gap_after_a_scan() {
        let mut book = Book::new("wallet", false);
        for template in TEMPLATES {
            for chain in 0..2 {
                let c = &mut book.template_mut(template).chains[chain as usize];
                assert!(!c.scan_done(0, 19, 0));
                assert!(c.scan_done(0, 20, 0));
                c.scanned_to(20);
                assert_eq!(c.reserved(), (0..20).collect::<Vec<_>>());
                assert_eq!((c.scanned, c.next()), (20, Some(20)));
                assert!(c.issue(20, &addr(template, chain, 20)));
                assert!(!c.scan_done(0, 40, 0));
                assert!(c.scan_done(0, 41, 0));
                c.mark_used(31, &addr(template, chain, 31));
                assert!(!c.scan_done(0, 51, 0));
                assert!(c.scan_done(0, 52, 0));
                c.scanned_to(52);
                assert_eq!((c.scanned, c.next()), (52, Some(52)));
                assert!(!c.scan_done(52, 151, WIDER_SCAN));
                assert!(c.scan_done(52, 152, WIDER_SCAN));
            }
        }
        assert!(book.valid());
    }

    #[test]
    fn a_use_from_another_copy_extends_only_its_own_chain_and_raises_the_revision() {
        let mut book = Book::new("wallet", true);
        let mut revision = 0;
        for template in TEMPLATES {
            for chain in 0..2 {
                book.template_mut(template).chains[chain as usize].scanned_to(20);
                let address = addr(template, chain, 0);
                assert!(book.record_use(template, chain, 0, &address));
                revision += 1;
                assert!(book.scan_needed);
                assert_eq!(book.scan_revision, revision);
                assert_eq!(book.find(&address), Some((template, chain, 0)));
                assert_eq!(book.template(template).chains[chain as usize].issued, 21);
                assert!(!book.record_use(template, chain, 0, &address));
                assert_eq!(book.scan_revision, revision);

                let address = addr(template, chain, 50);
                assert!(book.record_use(template, chain, 50, &address));
                revision += 1;
                assert_eq!(book.scan_revision, revision);
                assert_eq!(book.find(&address), Some((template, chain, 50)));
                assert_eq!(book.template(template).chains[chain as usize].issued, 71);
            }
        }
        assert_eq!(book.find("some other address"), None);
        assert!(book.valid());
        book.require_scan();
        assert_eq!(book.scan_revision, revision + 1);
    }

    #[test]
    fn valid_requires_each_record_key_to_be_below_issued_on_every_chain() {
        for template in TEMPLATES {
            for chain in 0..2 {
                for index in [0, 1, 2] {
                    let c = ChainBook { issued: 1, ..ChainBook::default() };
                    for (field, records) in [
                        ("handed_out", ChainBook { handed_out: [index].into(), ..c.clone() }),
                        ("used", ChainBook { used: [index].into(), ..c.clone() }),
                        ("addresses", ChainBook { addresses: [(index, addr(template, chain as u32, index))].into(), ..c.clone() }),
                        ("checked", ChainBook { checked: [(index, 55_000)].into(), ..c }),
                    ] {
                        let mut book = Book::new("wallet", true);
                        book.template_mut(template).chains[chain] = records;
                        assert_eq!(book.valid(), index < 1, "{} chain {chain}, {field} index {index}", template.name());
                    }
                }
            }
        }
    }

    #[test]
    fn the_version_one_file_has_all_three_template_keys_and_each_chains_fields() {
        let mut book = Book::new("wallet", false);
        assert!(book.scan_needed && !book.e2pq2);
        book.template_mut(Template::E4Hybrid3).scanned_height = [73_005, 73_006];
        book.lineages.push(Lineage { versions: vec![Version { txid: "tx".into(), inputs: vec!["input:1".into()] }] });
        let chain = json!({"issued": 0, "handed_out": [], "used": [], "scanned": 0, "addresses": {}, "checked": {}});
        let expected = json!({
            "version": 1, "wallet": "wallet", "scan_needed": true, "scan_revision": 0, "e2pq2": false,
            "templates": {
                "c0-pq2": {"chains": [chain.clone(), chain.clone()], "scanned_height": [0, 0]},
                "e4-hybrid3": {"chains": [chain.clone(), chain.clone()], "scanned_height": [73_005, 73_006]},
                "e2-pq2": {"chains": [chain.clone(), chain], "scanned_height": [0, 0]}
            },
            "lineages": [{"versions": [{"txid": "tx", "inputs": ["input:1"]}]}]
        });
        let written = serde_json::to_string(&book).unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&written).unwrap(), expected);
        assert_eq!(serde_json::from_str::<Book>(&written).unwrap(), book);

        let mut missing = expected;
        missing["templates"].as_object_mut().unwrap().remove("e2-pq2");
        assert!(!serde_json::from_value::<Book>(missing).unwrap().valid());
        book.version = 2;
        assert!(!book.valid());
        book.version = FILE_VERSION;
        book.template_mut(Template::C0Pq2).chains[0].checked.insert(0, 55_000);
        assert!(!book.valid());
        book.template_mut(Template::C0Pq2).chains[0].checked.clear();
        book.template_mut(Template::E2Pq2).chains[1].used.insert(1);
        assert!(!book.valid());
    }
}
