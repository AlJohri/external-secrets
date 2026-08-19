`DSQLAuthToken` generates an IAM authentication token for an [Amazon Aurora DSQL](https://docs.aws.amazon.com/aurora-dsql/latest/userguide/what-is-aurora-dsql.html) cluster.

Aurora DSQL has no database passwords. A client authenticates with a short-lived token signed from IAM credentials, so something has to mint one on a schedule; this generator does that inside ESO instead of a per-workload CronJob.

## Output Keys and Values

| Key        | Description                                                             |
| ---------- | ----------------------------------------------------------------------- |
| password   | the authentication token, used in place of a database password.         |
| hostname   | the cluster endpoint.                                                   |
| port       | the port Aurora DSQL listens on (always 5432).                          |
| endpoint   | `hostname:port`, for drivers that take a single address.                |
| expires_at | RFC3339 time at which the requested lifetime elapses (see below).       |

There is no `username` key. Unlike RDS IAM authentication, a DSQL token is not bound to a database role — the role is chosen when the connection is opened. Set it in your `ExternalSecret` template.

## Token lifetime

`spec.expiresIn` sets `X-Amz-Expires` and is capped by Aurora DSQL at just under one week.

That value is an upper bound, not a guarantee. The token is a presigned request, so it also stops working once the credentials that signed it expire, whichever comes first. Under IRSA or EKS Pod Identity the credential is usually the shorter of the two, and `expires_at` reports the requested lifetime, not the effective one.

Pace `refreshInterval` against the credential lifetime rather than against `expiresIn`.

## Database role

`spec.admin` selects the built-in `admin` role, which requires the `dsql:DbConnectAdmin` IAM action. Leave it unset for any other database role, which requires `dsql:DbConnect`. The two are signed differently, so the flag has to match the IAM permission the principal holds.

## Authentication

You can choose from three authentication mechanisms:

* static credentials using `spec.auth.secretRef`
* point to a IRSA Service Account with `spec.auth.jwt`
* use credentials from the [SDK default credentials chain](https://docs.aws.amazon.com/sdk-for-java/v1/developer-guide/credentials.html#credentials-default) from the controller environment

## Example Manifest

```yaml
{% include 'generator-dsql.yaml' %}
```

Example `ExternalSecret` that references the DSQL generator:
```yaml
{% include 'generator-dsql-example.yaml' %}
```
