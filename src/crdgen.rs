use kube::CustomResourceExt;

fn main() {
    print!(
        "{}",
        yaml_serde::to_string(&resource::AWSAssumeRole::crd()).unwrap()
    )
}
