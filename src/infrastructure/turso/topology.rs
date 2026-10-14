use turso::Value;

use crate::domain::ledger::FindingListFilter;
use crate::domain::topology::{
    Address, CreateAddress, CreateHost, CreateHostComponent, CreateHostPresence, CreateLink,
    CreatePort, CreateSegment, Host, HostAggregate, HostComponent, HostPresence, IngestBatch, Link,
    PatchHost, PatchSegment, Port, Segment, TopologySnapshot, TopologyUpsert, UpsertHost,
};
use crate::domain::{DomainError, DomainResult};
use crate::infrastructure::turso::store::{
    last_insert_id, now_rfc3339, storage_err, value_i64, value_opt_text, value_text, TursoStore,
};

fn parse_json_str_list(s: &str) -> Vec<String> {
    serde_json::from_str(s).unwrap_or_default()
}

fn segment_from_row(row: &turso::Row) -> DomainResult<Segment> {
    Ok(Segment {
        id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
        engagement_id: value_i64(&row.get_value(1).map_err(storage_err)?)?,
        name: value_text(&row.get_value(2).map_err(storage_err)?)?,
        cidrs: parse_json_str_list(&value_text(&row.get_value(3).map_err(storage_err)?)?),
        vlan: value_opt_text(&row.get_value(4).map_err(storage_err)?)?,
        notes: value_opt_text(&row.get_value(5).map_err(storage_err)?)?,
        source: value_opt_text(&row.get_value(6).map_err(storage_err)?)?,
        created_at: value_text(&row.get_value(7).map_err(storage_err)?)?,
    })
}

fn host_from_row(row: &turso::Row) -> DomainResult<Host> {
    Ok(Host {
        id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
        engagement_id: value_i64(&row.get_value(1).map_err(storage_err)?)?,
        segment_id: match row.get_value(2).map_err(storage_err)? {
            Value::Null => None,
            v => Some(value_i64(&v)?),
        },
        hostname: value_opt_text(&row.get_value(3).map_err(storage_err)?)?,
        role: value_text(&row.get_value(4).map_err(storage_err)?)?,
        status: value_text(&row.get_value(5).map_err(storage_err)?)?,
        tags: parse_json_str_list(&value_text(&row.get_value(6).map_err(storage_err)?)?),
        external_key: value_opt_text(&row.get_value(7).map_err(storage_err)?)?,
        first_seen: value_text(&row.get_value(8).map_err(storage_err)?)?,
        last_seen: value_text(&row.get_value(9).map_err(storage_err)?)?,
        source: value_opt_text(&row.get_value(10).map_err(storage_err)?)?,
        created_at: value_text(&row.get_value(11).map_err(storage_err)?)?,
        scope_hint: None,
    })
}

fn address_from_row(row: &turso::Row) -> DomainResult<Address> {
    Ok(Address {
        id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
        engagement_id: value_i64(&row.get_value(1).map_err(storage_err)?)?,
        host_id: value_i64(&row.get_value(2).map_err(storage_err)?)?,
        kind: value_text(&row.get_value(3).map_err(storage_err)?)?,
        value: value_text(&row.get_value(4).map_err(storage_err)?)?,
        mac: value_opt_text(&row.get_value(5).map_err(storage_err)?)?,
        first_seen: value_text(&row.get_value(6).map_err(storage_err)?)?,
        last_seen: value_text(&row.get_value(7).map_err(storage_err)?)?,
        source: value_opt_text(&row.get_value(8).map_err(storage_err)?)?,
    })
}

fn port_from_row(row: &turso::Row) -> DomainResult<Port> {
    Ok(Port {
        id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
        host_id: value_i64(&row.get_value(1).map_err(storage_err)?)?,
        proto: value_text(&row.get_value(2).map_err(storage_err)?)?,
        port: value_i64(&row.get_value(3).map_err(storage_err)?)?,
        state: value_opt_text(&row.get_value(4).map_err(storage_err)?)?,
        product: value_opt_text(&row.get_value(5).map_err(storage_err)?)?,
        version: value_opt_text(&row.get_value(6).map_err(storage_err)?)?,
        banner: value_opt_text(&row.get_value(7).map_err(storage_err)?)?,
        first_seen: value_text(&row.get_value(8).map_err(storage_err)?)?,
        last_seen: value_text(&row.get_value(9).map_err(storage_err)?)?,
        source: value_opt_text(&row.get_value(10).map_err(storage_err)?)?,
    })
}

fn link_from_row(row: &turso::Row) -> DomainResult<Link> {
    Ok(Link {
        id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
        engagement_id: value_i64(&row.get_value(1).map_err(storage_err)?)?,
        endpoint_a_type: value_text(&row.get_value(2).map_err(storage_err)?)?,
        endpoint_a_id: value_i64(&row.get_value(3).map_err(storage_err)?)?,
        endpoint_b_type: value_text(&row.get_value(4).map_err(storage_err)?)?,
        endpoint_b_id: value_i64(&row.get_value(5).map_err(storage_err)?)?,
        kind: value_text(&row.get_value(6).map_err(storage_err)?)?,
        directed: value_i64(&row.get_value(7).map_err(storage_err)?)? != 0,
        notes: value_opt_text(&row.get_value(8).map_err(storage_err)?)?,
        source: value_opt_text(&row.get_value(9).map_err(storage_err)?)?,
        created_at: value_text(&row.get_value(10).map_err(storage_err)?)?,
    })
}

fn presence_from_row(row: &turso::Row) -> DomainResult<HostPresence> {
    Ok(HostPresence {
        id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
        vector_id: value_i64(&row.get_value(1).map_err(storage_err)?)?,
        host_id: value_i64(&row.get_value(2).map_err(storage_err)?)?,
        kind: value_text(&row.get_value(3).map_err(storage_err)?)?,
        notes: value_opt_text(&row.get_value(4).map_err(storage_err)?)?,
        created_at: value_text(&row.get_value(5).map_err(storage_err)?)?,
    })
}

impl TursoStore {
    pub async fn create_segment(
        &self,
        engagement_id: i64,
        input: CreateSegment,
    ) -> DomainResult<Segment> {
        let now = now_rfc3339();
        let cidrs = serde_json::to_string(&input.cidrs).unwrap_or_else(|_| "[]".into());
        let id = {
            let guard = self.inner.lock().await;
            guard
                .conn
                .execute(
                    "INSERT INTO topo_segment (engagement_id, name, cidrs_json, vlan, notes, source, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    (
                        engagement_id,
                        input.name.clone(),
                        cidrs,
                        input.vlan.clone(),
                        input.notes.clone(),
                        input.source.clone(),
                        now,
                    ),
                )
                .await
                .map_err(storage_err)?;
            last_insert_id(&guard.conn).await?
        };
        self.get_segment(id)
            .await?
            .ok_or_else(|| DomainError::Storage("segment missing after insert".into()))
    }

    pub async fn get_segment(&self, id: i64) -> DomainResult<Option<Segment>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, engagement_id, name, cidrs_json, vlan, notes, source, created_at
                 FROM topo_segment WHERE id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        match rows.next().await.map_err(storage_err)? {
            Some(row) => Ok(Some(segment_from_row(&row)?)),
            None => Ok(None),
        }
    }

    pub async fn list_segments(&self, engagement_id: i64) -> DomainResult<Vec<Segment>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, engagement_id, name, cidrs_json, vlan, notes, source, created_at
                 FROM topo_segment WHERE engagement_id = ?1 ORDER BY id",
                [engagement_id],
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            out.push(segment_from_row(&row)?);
        }
        Ok(out)
    }

    pub async fn patch_segment(&self, id: i64, patch: PatchSegment) -> DomainResult<Segment> {
        let cur = self
            .get_segment(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("segment {id}")))?;
        let name = patch.name.unwrap_or(cur.name);
        let cidrs = patch.cidrs.unwrap_or(cur.cidrs);
        let vlan = match patch.vlan {
            Some(v) => v,
            None => cur.vlan,
        };
        let notes = match patch.notes {
            Some(v) => v,
            None => cur.notes,
        };
        let source = match patch.source {
            Some(v) => v,
            None => cur.source,
        };
        let cidrs_json = serde_json::to_string(&cidrs).unwrap_or_else(|_| "[]".into());
        {
            let guard = self.inner.lock().await;
            guard
                .conn
                .execute(
                    "UPDATE topo_segment SET name=?1, cidrs_json=?2, vlan=?3, notes=?4, source=?5 WHERE id=?6",
                    (name, cidrs_json, vlan, notes, source, id),
                )
                .await
                .map_err(storage_err)?;
        }
        self.get_segment(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("segment {id}")))
    }

    pub async fn delete_segment(&self, id: i64) -> DomainResult<()> {
        let guard = self.inner.lock().await;
        let n = guard
            .conn
            .execute("DELETE FROM topo_segment WHERE id = ?1", [id])
            .await
            .map_err(storage_err)?;
        if n == 0 {
            return Err(DomainError::not_found(format!("segment {id}")));
        }
        Ok(())
    }

    pub async fn create_host(&self, engagement_id: i64, input: CreateHost) -> DomainResult<Host> {
        let now = now_rfc3339();
        let role = input.role.unwrap_or_else(|| "unknown".into());
        let status = input.status.unwrap_or_else(|| "unknown".into());
        let tags = serde_json::to_string(&input.tags).unwrap_or_else(|_| "[]".into());
        let host_id = {
            let guard = self.inner.lock().await;
            guard
                .conn
                .execute(
                    "INSERT INTO topo_host (engagement_id, segment_id, hostname, role, status, tags_json, external_key, first_seen, last_seen, source, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    (
                        engagement_id,
                        input.segment_id,
                        input.hostname.clone(),
                        role,
                        status,
                        tags,
                        input.external_key.clone(),
                        now.clone(),
                        now.clone(),
                        input.source.clone(),
                        now,
                    ),
                )
                .await
                .map_err(storage_err)?;
            last_insert_id(&guard.conn).await?
        };
        for addr in input.addresses {
            self.add_address(host_id, engagement_id, addr).await?;
        }
        self.get_host(host_id)
            .await?
            .ok_or_else(|| DomainError::Storage("host missing after insert".into()))
    }

    pub async fn get_host(&self, id: i64) -> DomainResult<Option<Host>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, engagement_id, segment_id, hostname, role, status, tags_json, external_key, first_seen, last_seen, source, created_at
                 FROM topo_host WHERE id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        match rows.next().await.map_err(storage_err)? {
            Some(row) => Ok(Some(host_from_row(&row)?)),
            None => Ok(None),
        }
    }

    pub async fn list_hosts(&self, engagement_id: i64) -> DomainResult<Vec<Host>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, engagement_id, segment_id, hostname, role, status, tags_json, external_key, first_seen, last_seen, source, created_at
                 FROM topo_host WHERE engagement_id = ?1 ORDER BY id",
                [engagement_id],
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            out.push(host_from_row(&row)?);
        }
        Ok(out)
    }

    pub async fn patch_host(&self, id: i64, patch: PatchHost) -> DomainResult<Host> {
        let cur = self
            .get_host(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("host {id}")))?;
        let segment_id = match patch.segment_id {
            Some(v) => v,
            None => cur.segment_id,
        };
        let hostname = match patch.hostname {
            Some(v) => v,
            None => cur.hostname,
        };
        let role = patch.role.unwrap_or(cur.role);
        let status = patch.status.unwrap_or(cur.status);
        let tags = patch.tags.unwrap_or(cur.tags);
        let source = match patch.source {
            Some(v) => v,
            None => cur.source,
        };
        let tags_json = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".into());
        let now = now_rfc3339();
        {
            let guard = self.inner.lock().await;
            guard
                .conn
                .execute(
                    "UPDATE topo_host SET segment_id=?1, hostname=?2, role=?3, status=?4, tags_json=?5, source=?6, last_seen=?7 WHERE id=?8",
                    (segment_id, hostname, role, status, tags_json, source, now, id),
                )
                .await
                .map_err(storage_err)?;
        }
        self.get_host(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("host {id}")))
    }

    pub async fn delete_host(&self, id: i64) -> DomainResult<()> {
        {
            let guard = self.inner.lock().await;
            let mut rows = guard
                .conn
                .query(
                    "SELECT COUNT(*) FROM finding WHERE host_id = ?1",
                    [id],
                )
                .await
                .map_err(storage_err)?;
            if let Some(row) = rows.next().await.map_err(storage_err)? {
                let n = value_i64(&row.get_value(0).map_err(storage_err)?)?;
                if n > 0 {
                    return Err(DomainError::conflict(format!(
                        "host {id} referenced by {n} finding(s)"
                    )));
                }
            }
            let n = guard
                .conn
                .execute("DELETE FROM topo_host WHERE id = ?1", [id])
                .await
                .map_err(storage_err)?;
            if n == 0 {
                return Err(DomainError::not_found(format!("host {id}")));
            }
        }
        Ok(())
    }

    pub async fn add_address(
        &self,
        host_id: i64,
        engagement_id: i64,
        input: CreateAddress,
    ) -> DomainResult<Address> {
        let now = now_rfc3339();
        let id = {
            let guard = self.inner.lock().await;
            // upsert on unique (engagement, kind, value)
            let mut existing = guard
                .conn
                .query(
                    "SELECT id FROM topo_address WHERE engagement_id = ?1 AND kind = ?2 AND value = ?3",
                    (engagement_id, input.kind.clone(), input.value.clone()),
                )
                .await
                .map_err(storage_err)?;
            if let Some(row) = existing.next().await.map_err(storage_err)? {
                let aid = value_i64(&row.get_value(0).map_err(storage_err)?)?;
                drop(existing);
                guard
                    .conn
                    .execute(
                        "UPDATE topo_address SET host_id=?1, mac=COALESCE(?2, mac), last_seen=?3, source=COALESCE(?4, source) WHERE id=?5",
                        (
                            host_id,
                            input.mac.clone(),
                            now.clone(),
                            input.source.clone(),
                            aid,
                        ),
                    )
                    .await
                    .map_err(storage_err)?;
                aid
            } else {
                drop(existing);
                guard
                    .conn
                    .execute(
                        "INSERT INTO topo_address (engagement_id, host_id, kind, value, mac, first_seen, last_seen, source)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        (
                            engagement_id,
                            host_id,
                            input.kind.clone(),
                            input.value.clone(),
                            input.mac.clone(),
                            now.clone(),
                            now,
                            input.source.clone(),
                        ),
                    )
                    .await
                    .map_err(storage_err)?;
                last_insert_id(&guard.conn).await?
            }
        };
        self.get_address(id)
            .await?
            .ok_or_else(|| DomainError::Storage("address missing".into()))
    }

    pub async fn get_address(&self, id: i64) -> DomainResult<Option<Address>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, engagement_id, host_id, kind, value, mac, first_seen, last_seen, source
                 FROM topo_address WHERE id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        match rows.next().await.map_err(storage_err)? {
            Some(row) => Ok(Some(address_from_row(&row)?)),
            None => Ok(None),
        }
    }

    pub async fn list_addresses_for_engagement(
        &self,
        engagement_id: i64,
    ) -> DomainResult<Vec<Address>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, engagement_id, host_id, kind, value, mac, first_seen, last_seen, source
                 FROM topo_address WHERE engagement_id = ?1 ORDER BY id",
                [engagement_id],
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            out.push(address_from_row(&row)?);
        }
        Ok(out)
    }

    pub async fn add_port(&self, host_id: i64, input: CreatePort) -> DomainResult<Port> {
        let now = now_rfc3339();
        let id = {
            let guard = self.inner.lock().await;
            let mut existing = guard
                .conn
                .query(
                    "SELECT id FROM topo_port WHERE host_id = ?1 AND proto = ?2 AND port = ?3",
                    (host_id, input.proto.clone(), input.port),
                )
                .await
                .map_err(storage_err)?;
            if let Some(row) = existing.next().await.map_err(storage_err)? {
                let pid = value_i64(&row.get_value(0).map_err(storage_err)?)?;
                drop(existing);
                guard
                    .conn
                    .execute(
                        "UPDATE topo_port SET state=COALESCE(?1, state), product=COALESCE(?2, product),
                         version=COALESCE(?3, version), banner=COALESCE(?4, banner), last_seen=?5, source=COALESCE(?6, source)
                         WHERE id=?7",
                        (
                            input.state.clone(),
                            input.product.clone(),
                            input.version.clone(),
                            input.banner.clone(),
                            now,
                            input.source.clone(),
                            pid,
                        ),
                    )
                    .await
                    .map_err(storage_err)?;
                pid
            } else {
                drop(existing);
                guard
                    .conn
                    .execute(
                        "INSERT INTO topo_port (host_id, proto, port, state, product, version, banner, first_seen, last_seen, source)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                        (
                            host_id,
                            input.proto.clone(),
                            input.port,
                            input.state.clone(),
                            input.product.clone(),
                            input.version.clone(),
                            input.banner.clone(),
                            now.clone(),
                            now,
                            input.source.clone(),
                        ),
                    )
                    .await
                    .map_err(storage_err)?;
                last_insert_id(&guard.conn).await?
            }
        };
        self.get_port(id)
            .await?
            .ok_or_else(|| DomainError::Storage("port missing".into()))
    }

    pub async fn get_port(&self, id: i64) -> DomainResult<Option<Port>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, host_id, proto, port, state, product, version, banner, first_seen, last_seen, source
                 FROM topo_port WHERE id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        match rows.next().await.map_err(storage_err)? {
            Some(row) => Ok(Some(port_from_row(&row)?)),
            None => Ok(None),
        }
    }

    pub async fn list_ports_for_engagement(&self, engagement_id: i64) -> DomainResult<Vec<Port>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT p.id, p.host_id, p.proto, p.port, p.state, p.product, p.version, p.banner, p.first_seen, p.last_seen, p.source
                 FROM topo_port p
                 JOIN topo_host h ON h.id = p.host_id
                 WHERE h.engagement_id = ?1
                 ORDER BY p.id",
                [engagement_id],
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            out.push(port_from_row(&row)?);
        }
        Ok(out)
    }

    pub async fn create_link(&self, engagement_id: i64, input: CreateLink) -> DomainResult<Link> {
        let now = now_rfc3339();
        let kind = input.kind.unwrap_or_else(|| "observed".into());
        let directed = if input.directed { 1 } else { 0 };
        let id = {
            let guard = self.inner.lock().await;
            guard
                .conn
                .execute(
                    "INSERT INTO topo_link (engagement_id, endpoint_a_type, endpoint_a_id, endpoint_b_type, endpoint_b_id, kind, directed, notes, source, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    (
                        engagement_id,
                        input.endpoint_a_type.clone(),
                        input.endpoint_a_id,
                        input.endpoint_b_type.clone(),
                        input.endpoint_b_id,
                        kind,
                        directed,
                        input.notes.clone(),
                        input.source.clone(),
                        now,
                    ),
                )
                .await
                .map_err(storage_err)?;
            last_insert_id(&guard.conn).await?
        };
        self.get_link(id)
            .await?
            .ok_or_else(|| DomainError::Storage("link missing".into()))
    }

    pub async fn get_link(&self, id: i64) -> DomainResult<Option<Link>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, engagement_id, endpoint_a_type, endpoint_a_id, endpoint_b_type, endpoint_b_id, kind, directed, notes, source, created_at
                 FROM topo_link WHERE id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        match rows.next().await.map_err(storage_err)? {
            Some(row) => Ok(Some(link_from_row(&row)?)),
            None => Ok(None),
        }
    }

    pub async fn list_links(&self, engagement_id: i64) -> DomainResult<Vec<Link>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, engagement_id, endpoint_a_type, endpoint_a_id, endpoint_b_type, endpoint_b_id, kind, directed, notes, source, created_at
                 FROM topo_link WHERE engagement_id = ?1 ORDER BY id",
                [engagement_id],
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            out.push(link_from_row(&row)?);
        }
        Ok(out)
    }

    pub async fn delete_link(&self, id: i64) -> DomainResult<()> {
        let guard = self.inner.lock().await;
        let n = guard
            .conn
            .execute("DELETE FROM topo_link WHERE id = ?1", [id])
            .await
            .map_err(storage_err)?;
        if n == 0 {
            return Err(DomainError::not_found(format!("link {id}")));
        }
        Ok(())
    }

    pub async fn create_presence(
        &self,
        vector_id: i64,
        input: CreateHostPresence,
    ) -> DomainResult<HostPresence> {
        let now = now_rfc3339();
        let id = {
            let guard = self.inner.lock().await;
            guard
                .conn
                .execute(
                    "INSERT INTO topo_host_presence (vector_id, host_id, kind, notes, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(vector_id, host_id, kind) DO UPDATE SET notes=excluded.notes",
                    (
                        vector_id,
                        input.host_id,
                        input.kind.clone(),
                        input.notes.clone(),
                        now,
                    ),
                )
                .await
                .map_err(storage_err)?;
            // fetch id
            let mut rows = guard
                .conn
                .query(
                    "SELECT id FROM topo_host_presence WHERE vector_id=?1 AND host_id=?2 AND kind=?3",
                    (vector_id, input.host_id, input.kind.clone()),
                )
                .await
                .map_err(storage_err)?;
            let row = rows
                .next()
                .await
                .map_err(storage_err)?
                .ok_or_else(|| DomainError::Storage("presence missing".into()))?;
            value_i64(&row.get_value(0).map_err(storage_err)?)?
        };
        self.get_presence(id)
            .await?
            .ok_or_else(|| DomainError::Storage("presence missing".into()))
    }

    pub async fn get_presence(&self, id: i64) -> DomainResult<Option<HostPresence>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, vector_id, host_id, kind, notes, created_at FROM topo_host_presence WHERE id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        match rows.next().await.map_err(storage_err)? {
            Some(row) => Ok(Some(presence_from_row(&row)?)),
            None => Ok(None),
        }
    }

    pub async fn list_presences(&self, vector_id: i64) -> DomainResult<Vec<HostPresence>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, vector_id, host_id, kind, notes, created_at
                 FROM topo_host_presence WHERE vector_id = ?1 ORDER BY id",
                [vector_id],
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            out.push(presence_from_row(&row)?);
        }
        Ok(out)
    }

    pub async fn delete_presence(&self, id: i64) -> DomainResult<()> {
        let guard = self.inner.lock().await;
        let n = guard
            .conn
            .execute("DELETE FROM topo_host_presence WHERE id = ?1", [id])
            .await
            .map_err(storage_err)?;
        if n == 0 {
            return Err(DomainError::not_found(format!("presence {id}")));
        }
        Ok(())
    }

    pub async fn upsert_host_component(
        &self,
        host_id: i64,
        input: CreateHostComponent,
    ) -> DomainResult<HostComponent> {
        let now = now_rfc3339();
        let id = {
            let guard = self.inner.lock().await;
            let mut existing = guard
                .conn
                .query(
                    "SELECT id FROM topo_host_component WHERE host_id = ?1 AND kind = ?2 AND name = ?3",
                    (host_id, input.kind.clone(), input.name.clone()),
                )
                .await
                .map_err(storage_err)?;
            if let Some(row) = existing.next().await.map_err(storage_err)? {
                let cid = value_i64(&row.get_value(0).map_err(storage_err)?)?;
                drop(existing);
                guard
                    .conn
                    .execute(
                        "UPDATE topo_host_component SET version=COALESCE(?1, version), source=COALESCE(?2, source), last_seen=?3 WHERE id=?4",
                        (
                            input.version.clone(),
                            input.source.clone(),
                            now,
                            cid,
                        ),
                    )
                    .await
                    .map_err(storage_err)?;
                cid
            } else {
                drop(existing);
                guard
                    .conn
                    .execute(
                        "INSERT INTO topo_host_component (host_id, kind, name, version, source, first_seen, last_seen)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        (
                            host_id,
                            input.kind.clone(),
                            input.name.clone(),
                            input.version.clone(),
                            input.source.clone(),
                            now.clone(),
                            now,
                        ),
                    )
                    .await
                    .map_err(storage_err)?;
                last_insert_id(&guard.conn).await?
            }
        };
        self.get_host_component(id)
            .await?
            .ok_or_else(|| DomainError::Storage("component missing".into()))
    }

    pub async fn get_host_component(&self, id: i64) -> DomainResult<Option<HostComponent>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, host_id, kind, name, version, source, first_seen, last_seen
                 FROM topo_host_component WHERE id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        match rows.next().await.map_err(storage_err)? {
            Some(row) => Ok(Some(component_from_row(&row)?)),
            None => Ok(None),
        }
    }

    pub async fn list_host_components(&self, host_id: i64) -> DomainResult<Vec<HostComponent>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, host_id, kind, name, version, source, first_seen, last_seen
                 FROM topo_host_component WHERE host_id = ?1 ORDER BY id",
                [host_id],
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            out.push(component_from_row(&row)?);
        }
        Ok(out)
    }

    pub async fn list_components_for_engagement(
        &self,
        engagement_id: i64,
    ) -> DomainResult<Vec<HostComponent>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT c.id, c.host_id, c.kind, c.name, c.version, c.source, c.first_seen, c.last_seen
                 FROM topo_host_component c
                 JOIN topo_host h ON h.id = c.host_id
                 WHERE h.engagement_id = ?1
                 ORDER BY c.id",
                [engagement_id],
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            out.push(component_from_row(&row)?);
        }
        Ok(out)
    }

    pub async fn host_aggregate(&self, host_id: i64) -> DomainResult<HostAggregate> {
        let host = self
            .get_host(host_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("host {host_id}")))?;
        let addresses = self
            .list_addresses_for_engagement(host.engagement_id)
            .await?
            .into_iter()
            .filter(|a| a.host_id == host_id)
            .collect();
        let ports = self
            .list_ports_for_engagement(host.engagement_id)
            .await?
            .into_iter()
            .filter(|p| p.host_id == host_id)
            .collect();
        let components = self.list_host_components(host_id).await?;
        let open_findings = self
            .list_findings_filtered(
                Some(host.engagement_id),
                None,
                &FindingListFilter {
                    status: Some("open".into()),
                    kind: None,
                    host_id: Some(host_id),
                },
            )
            .await?;
        Ok(HostAggregate {
            host,
            addresses,
            ports,
            components,
            open_findings,
        })
    }

    pub async fn topology_snapshot(&self, engagement_id: i64) -> DomainResult<TopologySnapshot> {
        Ok(TopologySnapshot {
            engagement_id,
            segments: self.list_segments(engagement_id).await?,
            hosts: self.list_hosts(engagement_id).await?,
            addresses: self.list_addresses_for_engagement(engagement_id).await?,
            ports: self.list_ports_for_engagement(engagement_id).await?,
            links: self.list_links(engagement_id).await?,
            components: self.list_components_for_engagement(engagement_id).await?,
        })
    }

    pub async fn patch_finding_asset(
        &self,
        finding_id: i64,
        host_id: Option<Option<i64>>,
        port_id: Option<Option<i64>>,
    ) -> DomainResult<crate::domain::ledger::Finding> {
        {
            let guard = self.inner.lock().await;
            if let Some(h) = host_id {
                guard
                    .conn
                    .execute("UPDATE finding SET host_id = ?1 WHERE id = ?2", (h, finding_id))
                    .await
                    .map_err(storage_err)?;
            }
            if let Some(p) = port_id {
                guard
                    .conn
                    .execute("UPDATE finding SET port_id = ?1 WHERE id = ?2", (p, finding_id))
                    .await
                    .map_err(storage_err)?;
            }
        }
        self.get_finding(finding_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("finding {finding_id}")))
    }

    pub async fn count_open_ports(&self, engagement_id: i64) -> DomainResult<i64> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT COUNT(*) FROM topo_port p
                 JOIN topo_host h ON h.id = p.host_id
                 WHERE h.engagement_id = ?1 AND (p.state IS NULL OR p.state = 'open')",
                [engagement_id],
            )
            .await
            .map_err(storage_err)?;
        let row = rows
            .next()
            .await
            .map_err(storage_err)?
            .ok_or_else(|| DomainError::Storage("count missing".into()))?;
        value_i64(&row.get_value(0).map_err(storage_err)?)
    }

    /// Upsert batch; returns ingest batch summary.
    pub async fn topology_upsert(
        &self,
        engagement_id: i64,
        input: TopologyUpsert,
    ) -> DomainResult<IngestBatch> {
        let default_source = input.source.clone();

        // Resolve segment_name against existing + this-batch segments (hosts may arrive
        // in a later upsert without re-sending segments).
        let mut segment_by_name = std::collections::HashMap::new();
        for seg in self.list_segments(engagement_id).await? {
            segment_by_name.insert(seg.name.clone(), seg.id);
        }
        for s in input.segments {
            let existing = self.list_segments(engagement_id).await?;
            let seg = if let Some(found) = existing.into_iter().find(|x| x.name == s.name) {
                self.patch_segment(
                    found.id,
                    PatchSegment {
                        name: None,
                        cidrs: Some(s.cidrs),
                        vlan: Some(s.vlan),
                        notes: Some(s.notes),
                        source: Some(s.source.or_else(|| default_source.clone())),
                    },
                )
                .await?
            } else {
                self.create_segment(
                    engagement_id,
                    CreateSegment {
                        name: s.name.clone(),
                        cidrs: s.cidrs,
                        vlan: s.vlan,
                        notes: s.notes,
                        source: s.source.or_else(|| default_source.clone()),
                    },
                )
                .await?
            };
            segment_by_name.insert(seg.name.clone(), seg.id);
        }

        for h in input.hosts {
            let _ = self
                .upsert_host(engagement_id, h, &segment_by_name, &default_source)
                .await?;
        }
        let snap = self.topology_snapshot(engagement_id).await?;
        let ports_n = snap.ports.len() as i64;
        let addrs_n = snap.addresses.len() as i64;
        let hosts_n = snap.hosts.len() as i64;

        for link in input.links {
            let _ = self.create_link(engagement_id, link).await?;
        }

        let now = now_rfc3339();
        let summary = format!(
            "hosts={hosts_n} addresses={addrs_n} ports={ports_n}"
        );
        let format = default_source
            .as_deref()
            .unwrap_or("json")
            .to_string();
        let id = {
            let guard = self.inner.lock().await;
            guard
                .conn
                .execute(
                    "INSERT INTO topo_ingest_batch (engagement_id, format, summary, ledger_action_id, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    (
                        engagement_id,
                        format.clone(),
                        summary.clone(),
                        input.ledger_action_id,
                        now.clone(),
                    ),
                )
                .await
                .map_err(storage_err)?;
            last_insert_id(&guard.conn).await?
        };
        Ok(IngestBatch {
            id,
            engagement_id,
            format,
            summary,
            ledger_action_id: input.ledger_action_id,
            created_at: now,
            hosts_upserted: hosts_n,
            ports_upserted: ports_n,
            addresses_upserted: addrs_n,
        })
    }

    async fn upsert_host(
        &self,
        engagement_id: i64,
        h: UpsertHost,
        segment_by_name: &std::collections::HashMap<String, i64>,
        default_source: &Option<String>,
    ) -> DomainResult<Host> {
        let segment_specified = h.segment_id.is_some() || h.segment_name.is_some();
        let segment_id = if let Some(id) = h.segment_id {
            Some(id)
        } else if let Some(ref name) = h.segment_name {
            Some(*segment_by_name.get(name).ok_or_else(|| {
                DomainError::bad_request(format!("unknown segment_name '{name}'"))
            })?)
        } else {
            None
        };
        let source = h.source.clone().or_else(|| default_source.clone());

        // find by external_key or by address
        let mut existing_id: Option<i64> = None;
        if let Some(ek) = &h.external_key {
            let guard = self.inner.lock().await;
            let mut rows = guard
                .conn
                .query(
                    "SELECT id FROM topo_host WHERE engagement_id = ?1 AND external_key = ?2",
                    (engagement_id, ek.clone()),
                )
                .await
                .map_err(storage_err)?;
            if let Some(row) = rows.next().await.map_err(storage_err)? {
                existing_id = Some(value_i64(&row.get_value(0).map_err(storage_err)?)?);
            }
        }
        if existing_id.is_none() {
            for a in &h.addresses {
                let guard = self.inner.lock().await;
                let mut rows = guard
                    .conn
                    .query(
                        "SELECT host_id FROM topo_address WHERE engagement_id = ?1 AND kind = ?2 AND value = ?3",
                        (engagement_id, a.kind.clone(), a.value.clone()),
                    )
                    .await
                    .map_err(storage_err)?;
                if let Some(row) = rows.next().await.map_err(storage_err)? {
                    existing_id = Some(value_i64(&row.get_value(0).map_err(storage_err)?)?);
                    break;
                }
            }
        }

        let host = if let Some(hid) = existing_id {
            self.patch_host(
                hid,
                PatchHost {
                    // Only touch segment when caller specified id or name — never
                    // clear membership because a later batch omitted segments.
                    segment_id: if segment_specified {
                        Some(segment_id)
                    } else {
                        None
                    },
                    hostname: Some(h.hostname.clone()),
                    role: h.role.clone(),
                    status: h.status.clone(),
                    tags: if h.tags.is_empty() {
                        None
                    } else {
                        Some(h.tags.clone())
                    },
                    source: Some(source.clone()),
                },
            )
            .await?
        } else {
            self.create_host(
                engagement_id,
                CreateHost {
                    segment_id,
                    hostname: h.hostname.clone(),
                    role: h.role.clone(),
                    status: h.status.clone(),
                    tags: h.tags.clone(),
                    external_key: h.external_key.clone(),
                    source: source.clone(),
                    addresses: vec![],
                },
            )
            .await?
        };

        for a in h.addresses {
            let mut a = a;
            if a.source.is_none() {
                a.source = source.clone();
            }
            self.add_address(host.id, engagement_id, a).await?;
        }
        for p in h.ports {
            let mut p = p;
            if p.source.is_none() {
                p.source = source.clone();
            }
            self.add_port(host.id, p).await?;
        }
        Ok(host)
    }

    pub async fn endpoint_in_engagement(
        &self,
        engagement_id: i64,
        endpoint_type: &str,
        endpoint_id: i64,
    ) -> DomainResult<bool> {
        let guard = self.inner.lock().await;
        match endpoint_type {
            "segment" => {
                let mut rows = guard
                    .conn
                    .query(
                        "SELECT 1 FROM topo_segment WHERE id = ?1 AND engagement_id = ?2",
                        (endpoint_id, engagement_id),
                    )
                    .await
                    .map_err(storage_err)?;
                Ok(rows.next().await.map_err(storage_err)?.is_some())
            }
            "host" => {
                let mut rows = guard
                    .conn
                    .query(
                        "SELECT 1 FROM topo_host WHERE id = ?1 AND engagement_id = ?2",
                        (endpoint_id, engagement_id),
                    )
                    .await
                    .map_err(storage_err)?;
                Ok(rows.next().await.map_err(storage_err)?.is_some())
            }
            _ => Ok(false),
        }
    }
}

fn component_from_row(row: &turso::Row) -> DomainResult<HostComponent> {
    Ok(HostComponent {
        id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
        host_id: value_i64(&row.get_value(1).map_err(storage_err)?)?,
        kind: value_text(&row.get_value(2).map_err(storage_err)?)?,
        name: value_text(&row.get_value(3).map_err(storage_err)?)?,
        version: value_opt_text(&row.get_value(4).map_err(storage_err)?)?,
        source: value_opt_text(&row.get_value(5).map_err(storage_err)?)?,
        first_seen: value_text(&row.get_value(6).map_err(storage_err)?)?,
        last_seen: value_text(&row.get_value(7).map_err(storage_err)?)?,
    })
}
