# Deploying `pwned serve`

Run your own breached-password server, so that password checks stay on your own systems. Your apps can then use it with `PwnedPasswordsClient(base_url=...)`, as in [Checking passwords locally](python-api.md#checking-passwords-locally).

Extended CI runs the files below with Docker Compose and on a small Kubernetes cluster, using a few real ranges of data. They need `pwned` 0.12.0 or later.

## What you need

| | Connected network | No internet access |
|---|---|---|
| Data | A folder of range files | One index file |
| Disk space | 120 GB (the data is about 81 GB) | 60 GB (the file is about 50 GB) |
| First setup | About 3 hours to download | The same, plus 1 to 3 hours to build the file |
| Updates | A weekly job of about 2 hours. **No restart** | Carry a new file across, then restart |

- **Memory:** allow 1 GB for the download job. The server needs little of its own, but is faster with spare memory for the system to cache files.
- **Speed:** one server answered about 500 requests a second in a small test.

These are estimates from samples of the data, which grows over time.

## Docker Compose

Create the data folder. The container runs as user 65532, which must own it.

```bash title="Compose: create the data folder"
sudo install -d -o 65532 -g 65532 /srv/pwned/data
cd /srv/pwned
```

Save this as `/srv/pwned/compose.yaml`:

```yaml title="compose.yaml"
name: pwned

x-pwned: &pwned
  image: ghcr.io/domfahey/pwned:0.12.0
  read_only: true
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]

services:
  serve:
    <<: *pwned
    command: serve --host 0.0.0.0 --offline-db /data/pwned-sha1
    restart: unless-stopped
    ports: ["127.0.0.1:8080:8080"]
    volumes: ["./data:/data:ro"]
    healthcheck:
      test:
        - CMD
        - python
        - -c
        - import urllib.request; urllib.request.urlopen("http://127.0.0.1:8080/range/FFFFF", timeout=5)
      interval: 30s
      timeout: 10s

  update:
    <<: *pwned
    command: offline download /data/pwned-sha1 --max-retries 10
    profiles: [update]
    volumes: ["./data:/data"]
```

Download the data, then start the server. If the download stops early, run it again and it continues.

```bash title="Compose: download and start"
docker compose run --rm update
docker compose up --detach --wait serve
```

`--wait` returns when the health check passes. The check asks for the last range, because `/healthz` shows only that the server is running, not that it has data.

**Update the data every week** with a line in root's crontab (`sudo crontab -e`):

```text title="Compose: crontab"
0 3 * * 0 cd /srv/pwned && docker compose run --rm update || logger -p user.err "pwned update failed"
```

The server uses each updated range at once.

**Add HTTPS.** The server speaks only HTTP, and the file above makes it reachable only from the same machine. To use it from other machines, put a reverse proxy in front. Without HTTPS, someone on the network could change an answer to "not breached". This `Caddyfile` is for [Caddy](https://caddyserver.com/) on the same machine:

```text title="Caddyfile"
pwned.example.com {
	tls /etc/caddy/pwned.crt /etc/caddy/pwned.key
	reverse_proxy 127.0.0.1:8080
}
```

## Kubernetes

Save this as `pwned.yaml`. It needs a default storage class, or a `storageClassName` in the volume claim.

```yaml title="pwned.yaml"
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: pwned-data
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 120Gi
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: pwned-serve
spec:
  replicas: 1
  strategy:
    type: Recreate
  selector:
    matchLabels: {app: pwned-serve}
  template:
    metadata:
      labels: {app: pwned-serve}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        # Without this, every start goes through a million files.
        fsGroupChangePolicy: OnRootMismatch
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: serve
          image: ghcr.io/domfahey/pwned:0.12.0
          args: [serve, --host, 0.0.0.0, --offline-db, /data/pwned-sha1]
          ports:
            - containerPort: 8080
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
          readinessProbe:
            # The last range, so that an unfinished download is not ready.
            httpGet: {path: /range/FFFFF, port: 8080}
            timeoutSeconds: 5
          livenessProbe:
            httpGet: {path: /healthz, port: 8080}
            timeoutSeconds: 5
          resources:
            requests: {cpu: 250m, memory: 256Mi}
          volumeMounts:
            - {name: data, mountPath: /data, readOnly: true}
      volumes:
        - name: data
          persistentVolumeClaim: {claimName: pwned-data}
---
apiVersion: v1
kind: Service
metadata:
  name: pwned-serve
spec:
  selector: {app: pwned-serve}
  ports:
    - port: 80
      targetPort: 8080
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: pwned-update
spec:
  schedule: "0 3 * * 0"
  concurrencyPolicy: Forbid
  jobTemplate:
    spec:
      backoffLimit: 2
      activeDeadlineSeconds: 86400
      template:
        metadata:
          labels: {app: pwned-update}
        spec:
          restartPolicy: Never
          automountServiceAccountToken: false
          securityContext:
            runAsNonRoot: true
            runAsUser: 65532
            runAsGroup: 65532
            fsGroup: 65532
            fsGroupChangePolicy: OnRootMismatch
            seccompProfile: {type: RuntimeDefault}
          # Run next to the server, because most volumes attach to one machine at a time.
          affinity:
            podAffinity:
              requiredDuringSchedulingIgnoredDuringExecution:
                - topologyKey: kubernetes.io/hostname
                  labelSelector:
                    matchLabels: {app: pwned-serve}
          containers:
            - name: update
              image: ghcr.io/domfahey/pwned:0.12.0
              args: [offline, download, /data/pwned-sha1, --max-retries, "10"]
              securityContext:
                allowPrivilegeEscalation: false
                readOnlyRootFilesystem: true
                capabilities: {drop: [ALL]}
              resources:
                requests: {cpu: 500m, memory: 1Gi}
              volumeMounts:
                - {name: data, mountPath: /data}
          volumes:
            - name: data
              persistentVolumeClaim: {claimName: pwned-data}
  successfulJobsHistoryLimit: 1
  failedJobsHistoryLimit: 3
```

Create everything, and start the first download without waiting for the schedule:

```bash title="Kubernetes: install"
kubectl create namespace pwned
kubectl --namespace pwned apply --filename pwned.yaml
kubectl --namespace pwned create job --from=cronjob/pwned-update pwned-first-download
kubectl --namespace pwned wait --for=condition=complete --timeout=24h job/pwned-first-download
```

The last command keeps waiting even if the download has failed. To check on it, run `kubectl --namespace pwned get job,pod` in another terminal, and `kubectl --namespace pwned logs job/pwned-first-download`.

Until there is data, the server keeps restarting and is not ready. That is expected. When the download is done, restart it once so that it doesn't wait for its next try:

```bash title="Kubernetes: start the server"
kubectl --namespace pwned rollout restart deployment/pwned-serve
kubectl --namespace pwned rollout status deployment/pwned-serve --timeout=10m
```

Apps in the cluster can use `http://pwned-serve.pwned`. For anything outside it, add an ingress with HTTPS.

## Networks with no internet access

On a connected machine with about 200 GB of free disk space, download the data, build the index file and record its checksum. Save the container image too, if the isolated network has no copy.

```bash title="Isolated: prepare the files"
pwned offline download pwned-sha1 --max-retries 10
pwned offline compact pwned-sha1 pwned-sha1.pwnb --overwrite
sha256sum pwned-sha1.pwnb > pwned-sha1.pwnb.sha256
docker pull ghcr.io/domfahey/pwned:0.12.0
docker save --output pwned-image.tar ghcr.io/domfahey/pwned:0.12.0
```

Carry the files across. On the server, set up the Compose files as above, with two changes to `compose.yaml`: remove the `update` service, and change `/data/pwned-sha1` to `/data/pwned-sha1.pwnb`. Then, in the folder with the files you carried:

```bash title="Isolated: install the files"
sha256sum --check pwned-sha1.pwnb.sha256
docker load --input pwned-image.tar
sudo install -o 65532 -g 65532 -m 400 pwned-sha1.pwnb /srv/pwned/data/pwned-sha1.pwnb.new
sudo mv /srv/pwned/data/pwned-sha1.pwnb.new /srv/pwned/data/pwned-sha1.pwnb
cd /srv/pwned
docker compose up --detach --wait serve
docker compose restart serve
```

For an update, repeat both steps. You can leave out the image. The server uses the old file until the restart, so the disk needs room for two.

## Check it

Ask for a password you know is breached:

```bash title="Check the server"
curl --fail --silent http://127.0.0.1:8080/range/5BAA6 | grep 1E4C9B93F3F0682250B6CF8331B7EE68FD8:
```

This prints the number of times `password` appears in breaches. If the range is missing, it prints nothing and fails.

## Watch it

Old data still gives answers that look normal, so watch the updates as well as the server.

- **The server:** `/metrics` has Prometheus counters. Alert when `pwned_range_errors_total` rises, which can mean missing data.
- **Updates on Kubernetes:** with kube-state-metrics, this alerts when none has succeeded for two weeks:

    ```text title="Alert rule"
    time() - kube_cronjob_status_last_successful_time{cronjob="pwned-update"} > 1209600
    ```

- **Updates with Compose:** watch the system log for `pwned update failed`.

## Limits

- **One server.** More copies need storage that several machines can read at once, or a copy of the data each.
- **A client that sends one byte at a time** can hold a connection open. A reverse proxy stops this.
- **Apps should decide what happens when the server is down.** See `fail_open` for the [validators](python-api.md#checking-passwords-locally), and `UNKNOWN` for [login checks](login-checks.md).
- **Not tested:** the full data set, network storage, SELinux, and clusters with more than one machine.
