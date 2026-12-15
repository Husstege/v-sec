export type Proof = {
    body: string;
    signature: string;
};
export type Task = {
    task: string;
    fields: string[];
    record: string;
};
export type Decision = {
    id: string;
    status: string;
    receipt?: Proof;
    envelope?: string;
    data?: Record<string, string>;
};
export declare class VsecClient {
    private cfg;
    private port;
    private pending;
    constructor(profile?: string, port?: number);
    private call;
    health(): Promise<any>;
    request(task: Task): Promise<Decision>;
    status(id: string): Promise<Decision>;
    cancel(id: string): Promise<Decision>;
    receipt(id: string): Promise<any>;
    verify(proof: Proof): any;
    receive(id: string): Promise<Decision>;
    waitAndReceive(r: Decision, seconds?: number): Promise<Decision>;
}
